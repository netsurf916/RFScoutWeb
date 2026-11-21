package analysis

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// data/surveillance_signatures.csv is a verbatim copy of RFScout's
// authoritative fact database (refresh it with tools/sync_firmware_data.py).
//
//go:embed data/surveillance_signatures.csv
var signaturesCSV []byte

// Fact is one row of the surveillance database. IDs and signature numbers
// follow tools/update_surveillance.py: facts are numbered from 1 in file
// order, and each (type, brand) pair becomes a signature in order of first
// appearance.
type Fact struct {
	ID         int    `json:"id"`
	Signature  int    `json:"signature"`
	Kind       string `json:"kind"`  // CSV type: ALPR, CAM, ...
	Class      string `json:"class"` // display class: "Camera / doorbell", ...
	Brand      string `json:"brand"`
	Signal     string `json:"signal"`
	Value      string `json:"value"`
	Weight     int    `json:"weight"`
	Provenance string `json:"provenance,omitempty"`
	Decoder    string `json:"decoder,omitempty"`
	Notes      string `json:"notes,omitempty"`

	numeric uint32
	atoms   []regexAtom
}

// Signature is one (class, brand) hypothesis.
type Signature struct {
	ID    int    `json:"id"`
	Kind  string `json:"kind"`
	Class string `json:"class"`
	Brand string `json:"brand"`
}

// Class display names, matching surveillance_name() in the firmware.
var classNames = map[string]string{
	"ALPR":    "ALPR",
	"BODY":    "Body camera",
	"DRONE":   "Drone",
	"CAM":     "Camera / doorbell",
	"GLASS":   "Smart glasses",
	"AUDIO":   "Acoustic sensor",
	"TRACKER": "Tracker",
	"OTHER":   "Surveillance",
}

var decodedProtocolBits = map[string]uint32{
	"apple_findmy":    DecodedAppleFindMy,
	"google_find_hub": DecodedGoogleFindHub,
	"open_drone_id":   DecodedOpenDroneID,
}

// Evidence thresholds (device_config evidence levels).
const (
	ThresholdEverything  = 1
	ThresholdPossible    = 2
	ThresholdProbable    = 4
	ThresholdDistinctive = 6
)

// Evidence source bits, matching SURVEILLANCE_EVIDENCE_*.
var evidenceSource = map[string]string{
	"oui":              "oui",
	"name_contains":    "name",
	"name_prefix":      "name",
	"name_regex":       "name",
	"ssid_regex":       "ssid",
	"company_id":       "company_id",
	"service_uuid16":   "service_uuid",
	"service_uuid128":  "service_uuid",
	"decoded_protocol": "payload",
	"remote_id":        "remote_id",
}

// Database is the parsed fact table.
type Database struct {
	Facts      []Fact
	Signatures []Signature // index 0 is "none"
	byOUI      map[uint32][]int
}

var (
	dbOnce sync.Once
	dbVal  *Database
	dbErr  error
)

// Facts returns the embedded database, parsed once.
func Facts() (*Database, error) {
	dbOnce.Do(func() { dbVal, dbErr = ParseDatabase(signaturesCSV) })
	return dbVal, dbErr
}

var hexOnly = regexp.MustCompile(`[^0-9A-Fa-f]`)

func normHex(v string, digits, line int) (string, error) {
	r := strings.ToUpper(hexOnly.ReplaceAllString(v, ""))
	if len(r) != digits {
		return "", fmt.Errorf("invalid %d-bit value at line %d: %s", digits*4, line, v)
	}
	return r, nil
}

// ParseDatabase validates and compiles a surveillance_signatures.csv.
func ParseDatabase(src []byte) (*Database, error) {
	rd := csv.NewReader(bytes.NewReader(src))
	rows, err := rd.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) < 1 {
		return nil, fmt.Errorf("empty surveillance database")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.TrimSpace(h)] = i
	}
	for _, need := range []string{"type", "brand", "signal", "value", "weight", "provenance"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("surveillance database lacks column %q", need)
		}
	}
	get := func(r []string, name string) string {
		if i, ok := col[name]; ok && i < len(r) {
			return strings.TrimSpace(r[i])
		}
		return ""
	}
	db := &Database{Signatures: []Signature{{}}, byOUI: map[uint32][]int{}}
	sigs := map[[2]string]int{}
	for n, r := range rows[1:] {
		line := n + 2
		kind := strings.ToUpper(get(r, "type"))
		f := Fact{
			ID: len(db.Facts) + 1, Kind: kind, Brand: get(r, "brand"),
			Signal: strings.ToLower(get(r, "signal")), Value: get(r, "value"),
			Provenance: get(r, "provenance"), Decoder: get(r, "decoder"), Notes: get(r, "notes"),
		}
		class, ok := classNames[kind]
		if !ok {
			return nil, fmt.Errorf("unsupported surveillance class at line %d: %s", line, kind)
		}
		f.Class = class
		if f.Brand == "" {
			return nil, fmt.Errorf("missing brand at line %d", line)
		}
		if f.Weight, err = strconv.Atoi(get(r, "weight")); err != nil || (f.Weight != 1 && f.Weight != 2 && f.Weight != 4) {
			return nil, fmt.Errorf("weight must be 1, 2, or 4 at line %d", line)
		}
		key := [2]string{kind, f.Brand}
		if _, ok := sigs[key]; !ok {
			sigs[key] = len(db.Signatures)
			db.Signatures = append(db.Signatures, Signature{ID: len(db.Signatures), Kind: kind, Class: class, Brand: f.Brand})
		}
		f.Signature = sigs[key]
		switch f.Signal {
		case "oui":
			if f.Value, err = normHex(f.Value, 6, line); err != nil {
				return nil, err
			}
			v, _ := strconv.ParseUint(f.Value, 16, 32)
			f.numeric = uint32(v)
			db.byOUI[f.numeric] = append(db.byOUI[f.numeric], len(db.Facts))
		case "company_id", "service_uuid16":
			if f.Value, err = normHex(f.Value, 4, line); err != nil {
				return nil, err
			}
			v, _ := strconv.ParseUint(f.Value, 16, 32)
			f.numeric = uint32(v)
		case "service_uuid128":
			if f.Value, err = normHex(f.Value, 32, line); err != nil {
				return nil, err
			}
		case "remote_id":
			if f.Value != "0" && f.Value != "1" {
				return nil, fmt.Errorf("remote_id value must be 0 or 1 at line %d", line)
			}
			if f.Value == "1" {
				f.numeric = 1
			}
		case "decoded_protocol":
			bit, ok := decodedProtocolBits[f.Value]
			if !ok {
				return nil, fmt.Errorf("unsupported decoded protocol at line %d: %s", line, f.Value)
			}
			f.numeric = bit
		case "name_regex", "ssid_regex":
			if f.atoms, err = compileBoundedRegex(f.Value, line); err != nil {
				return nil, err
			}
		case "name_contains", "name_prefix":
		default:
			return nil, fmt.Errorf("unsupported signal at line %d: %s", line, f.Signal)
		}
		db.Facts = append(db.Facts, f)
	}
	return db, nil
}

// Observation is what one packet contributes to fact matching, in the shape
// of the firmware's rf_device_t.
type Observation struct {
	Address      MAC
	HasName      bool
	Name         []byte
	WiFiAP       bool   // a Wi-Fi AP observation (last_source Wi-Fi, wifi_is_ap)
	SSID         []byte // only for WiFiAP
	CompanyID    uint16
	ServiceUUIDs []uint16
	UUID128s     []string
	Decoded      uint8
	HasRemoteID  bool
}

func upperASCII(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 32
	}
	return c
}

func startsWithCI(v []byte, frag string) bool {
	if len(frag) > len(v) {
		return false
	}
	for i := 0; i < len(frag); i++ {
		if upperASCII(v[i]) != upperASCII(frag[i]) {
			return false
		}
	}
	return true
}

func containsCI(v []byte, frag string) bool {
	for i := 0; i < len(v); i++ {
		if startsWithCI(v[i:], frag) {
			return true
		}
	}
	return false
}

// Match returns the IDs of every fact the observation matches, mirroring
// surveillance_database_match_observation plus the 128-bit UUID matcher.
func (db *Database) Match(o Observation) []int {
	var ids []int
	prefix := uint32(o.Address[0])<<16 | uint32(o.Address[1])<<8 | uint32(o.Address[2])
	for i := range db.Facts {
		f := &db.Facts[i]
		m := false
		switch f.Signal {
		case "oui":
			m = prefix == f.numeric
		case "name_contains":
			m = o.HasName && containsCI(o.Name, f.Value)
		case "name_prefix":
			m = o.HasName && startsWithCI(o.Name, f.Value)
		case "name_regex":
			m = o.HasName && regexMatch(f.atoms, o.Name)
		case "ssid_regex":
			m = o.WiFiAP && len(o.SSID) > 0 && len(o.SSID) <= 32 && regexMatch(f.atoms, o.SSID)
		case "company_id":
			m = uint32(o.CompanyID) == f.numeric
		case "service_uuid16":
			for _, u := range o.ServiceUUIDs {
				if uint32(u) == f.numeric {
					m = true
					break
				}
			}
		case "service_uuid128":
			for _, u := range o.UUID128s {
				if u == f.Value {
					m = true
					break
				}
			}
		case "decoded_protocol":
			m = uint32(o.Decoded)&f.numeric != 0
		case "remote_id":
			m = o.HasRemoteID == (f.numeric != 0)
		}
		if m {
			ids = append(ids, f.ID)
		}
	}
	return ids
}

// CaseResult is the scored outcome of an accumulated evidence set.
type CaseResult struct {
	Score     int      `json:"score"`
	Signature int      `json:"signature,omitempty"`
	Class     string   `json:"class,omitempty"`
	Brand     string   `json:"brand,omitempty"`
	Sources   []string `json:"sources,omitempty"`
	Facts     []int    `json:"facts,omitempty"`
}

// Classification returns the class when the score reaches threshold.
func (c CaseResult) Classification(threshold int) string {
	if c.Score >= threshold && c.Score > 0 {
		return c.Class
	}
	return ""
}

// Evaluate scores an evidence set exactly as the firmware's evaluate_case:
// per signature, the sum of unique fact weights, except that alternative
// SSID regexes for one signature count only the strongest; the best
// signature wins, ties going to the earlier one; scores saturate at 255.
func (db *Database) Evaluate(facts map[int]bool) CaseResult {
	n := len(db.Signatures)
	scores := make([]int, n)
	ssidW := make([]int, n)
	sources := make([]map[string]bool, n)
	ids := make([]int, 0, len(facts))
	for id := range facts {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		if id < 1 || id > len(db.Facts) {
			continue
		}
		f := db.Facts[id-1]
		s := f.Signature
		if f.Signal == "ssid_regex" {
			if f.Weight > ssidW[s] {
				scores[s] += f.Weight - ssidW[s]
				ssidW[s] = f.Weight
			}
		} else {
			scores[s] += f.Weight
		}
		if sources[s] == nil {
			sources[s] = map[string]bool{}
		}
		sources[s][evidenceSource[f.Signal]] = true
	}
	res := CaseResult{Facts: ids}
	for s := 1; s < n; s++ {
		sc := scores[s]
		if sc > 255 {
			sc = 255
		}
		if sc > res.Score {
			res.Score = sc
			res.Signature = s
			res.Class = db.Signatures[s].Class
			res.Brand = db.Signatures[s].Brand
			res.Sources = res.Sources[:0]
			for src := range sources[s] {
				res.Sources = append(res.Sources, src)
			}
			sort.Strings(res.Sources)
		}
	}
	return res
}

// Bounded regex: a port of the generator's compile_bounded_regex and the
// firmware's surveillance_regex_match, so patterns accept and reject
// exactly the same strings on both sides.
const (
	regexMaxAtoms = 32
	regexMaxInput = 32
)

type regexAtom struct {
	set      [128]bool
	min, max int
}

var repeatRE = regexp.MustCompile(`^\{([0-9]{1,2})(?:,([0-9]{1,2}))?\}`)

func compileBoundedRegex(p string, line int) ([]regexAtom, error) {
	if len(p) > 96 || !strings.HasPrefix(p, "^") || !strings.HasSuffix(p, "$") || len(p) < 2 {
		return nil, fmt.Errorf("regex requires ^...$ and <= 96 chars at line %d", line)
	}
	for i := 0; i < len(p); i++ {
		if p[i] >= 128 {
			return nil, fmt.Errorf("regex must be ASCII at line %d", line)
		}
	}
	var atoms []regexAtom
	i, end := 1, len(p)-1
	for i < end {
		var a regexAtom
		ch := p[i]
		switch {
		case ch == '[':
			cl := strings.IndexByte(p[i+1:end], ']')
			if cl < 0 {
				return nil, fmt.Errorf("unterminated regex class at line %d", line)
			}
			cl += i + 1
			c := p[i+1 : cl]
			if c == "" || c[0] == '^' {
				return nil, fmt.Errorf("unsupported regex class at line %d", line)
			}
			for k := 0; k < len(c); {
				if k+2 < len(c) && c[k+1] == '-' {
					if c[k] > c[k+2] {
						return nil, fmt.Errorf("invalid regex range at line %d", line)
					}
					for x := c[k]; ; x++ {
						a.set[x] = true
						if x == c[k+2] {
							break
						}
					}
					k += 3
				} else {
					a.set[c[k]] = true
					k++
				}
			}
			i = cl + 1
		case ch == '\\':
			i++
			if i >= end {
				return nil, fmt.Errorf("trailing regex escape at line %d", line)
			}
			e := p[i]
			switch {
			case e == 'd':
				for x := '0'; x <= '9'; x++ {
					a.set[x] = true
				}
			case e == 'w':
				for _, x := range "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" {
					a.set[x] = true
				}
			case strings.IndexByte(`\-_.[]{}?^$`, e) >= 0:
				a.set[e] = true
			default:
				return nil, fmt.Errorf("unsupported regex escape at line %d", line)
			}
			i++
		case strings.IndexByte("()*+|.^${}?", ch) >= 0:
			return nil, fmt.Errorf("unsupported regex operator at line %d: %c", line, ch)
		default:
			a.set[ch] = true
			i++
		}
		a.min, a.max = 1, 1
		if i < end && p[i] == '?' {
			a.min = 0
			i++
		} else if i < end && p[i] == '{' {
			m := repeatRE.FindStringSubmatch(p[i:end])
			if m == nil {
				return nil, fmt.Errorf("invalid bounded repeat at line %d", line)
			}
			a.min, _ = strconv.Atoi(m[1])
			a.max = a.min
			if m[2] != "" {
				a.max, _ = strconv.Atoi(m[2])
			}
			i += len(m[0])
		}
		if a.max > regexMaxInput || a.min > a.max {
			return nil, fmt.Errorf("invalid regex repeat bounds at line %d", line)
		}
		atoms = append(atoms, a)
		if len(atoms) > regexMaxAtoms {
			return nil, fmt.Errorf("regex too many atoms at line %d", line)
		}
	}
	total := 0
	for _, a := range atoms {
		total += a.min
	}
	if len(atoms) == 0 || total > regexMaxInput {
		return nil, fmt.Errorf("regex exceeds SSID/name length at line %d", line)
	}
	return atoms, nil
}

func regexMatch(atoms []regexAtom, text []byte) bool {
	if len(atoms) == 0 || len(atoms) > regexMaxAtoms || len(text) > regexMaxInput {
		return false
	}
	var reach, next [regexMaxInput + 1]bool
	reach[0] = true
	for _, a := range atoms {
		next = [regexMaxInput + 1]bool{}
		for start := 0; start <= len(text); start++ {
			if !reach[start] {
				continue
			}
			if a.min == 0 {
				next[start] = true
			}
			for c := 1; c <= a.max && start+c <= len(text); c++ {
				ch := text[start+c-1]
				if ch >= 128 || !a.set[ch] {
					break
				}
				if c >= a.min {
					next[start+c] = true
				}
			}
		}
		reach = next
	}
	return reach[len(text)]
}
