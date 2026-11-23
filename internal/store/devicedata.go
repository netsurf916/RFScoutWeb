package store

// Device data that is not a surveillance sighting: the device's own logs,
// its GPS breadcrumbs, Hotspots history, sightings and gateway probe
// reports, and LoRa packets (see lora.go). Each arrives through POST /v1/records with its own record type
// and lands in its own table here, so none of it can reach the surveillance
// map, its position estimates or its counts.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Record types routed away from the records table.
const (
	TypeLog          = "log"
	TypeBreadcrumb   = "breadcrumb"
	HotspotTypeStart = "hotspot_"
)

// RecordKind says which table a record type belongs to.
func RecordKind(recordType string) string {
	switch {
	case recordType == TypeLog:
		return "log"
	case recordType == TypeBreadcrumb:
		return "breadcrumb"
	case strings.HasPrefix(recordType, HotspotTypeStart):
		return "hotspot"
	case strings.HasPrefix(recordType, LoraTypeStart):
		// Never "record": a LoRa packet is not a surveillance sighting.
		return "lora"
	}
	return "record"
}

func migrateDeviceData(db *sql.DB) error {
	// Created only once: a contentless FTS index has no IF NOT EXISTS
	// problems, but CREATE VIRTUAL TABLE does not accept it before 3.37
	// in every build, so check first.
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'device_logs_fts'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		// tokenchars keep MAC addresses, ISO times and snake_case names as
		// single tokens; queries use prefix matching.
		if _, err := db.Exec(`CREATE VIRTUAL TABLE device_logs_fts USING fts5(text, content='', tokenize="unicode61 tokenchars '_.:-'")`); err != nil {
			return fmt.Errorf("create log search index: %w", err)
		}
	}
	return nil
}

func rawMap(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	return m
}

// logSearchText flattens one log line into "key value" pairs for the
// search index, so a search for a value never depends on JSON punctuation.
func logSearchText(deviceID string, m map[string]any) string {
	var b strings.Builder
	b.WriteString(deviceID)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte(' ')
		switch v := m[k].(type) {
		case string:
			b.WriteString(v)
		case float64:
			b.WriteString(strconv.FormatFloat(v, 'f', -1, 64))
		case bool:
			b.WriteString(strconv.FormatBool(v))
		case nil:
		default:
			j, _ := json.Marshal(v)
			b.Write(j)
		}
	}
	return b.String()
}

func parseLogTime(m map[string]any) *int64 {
	if s, ok := m["time"].(string); ok {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			u := t.Unix()
			return &u
		}
	}
	return nil
}

// InsertLogs stores device log lines, skipping any (device_id, seq)
// already on file, and indexes each new one for search.
func (s *Store) InsertLogs(deviceID string, recs []Record) (inserted int, err error) {
	err = s.withTx(func(tx *sql.Tx) error {
		ins, err := tx.Prepare(`INSERT INTO device_logs (device_id, seq, received_at, utc, type, app, segment, line, raw)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(device_id, seq) DO NOTHING`)
		if err != nil {
			return err
		}
		defer ins.Close()
		idx, err := tx.Prepare(`INSERT INTO device_logs_fts (rowid, text) VALUES (?, ?)`)
		if err != nil {
			return err
		}
		defer idx.Close()
		now := time.Now().Unix()
		for _, r := range recs {
			m := rawMap(r.Raw)
			if m == nil {
				m = map[string]any{}
			}
			utc := r.UTC
			if utc == nil {
				utc = parseLogTime(m)
			}
			typ, _ := m["type"].(string)
			app, _ := m["app"].(string)
			raw := string(r.Raw)
			if raw == "" {
				raw = "{}"
			}
			res, err := ins.Exec(deviceID, r.Seq, now, utc, nullableString(typ), nullableString(app),
				(r.Seq>>32)&0xFFFF, r.Seq&0xFFFFFFFF, raw)
			if err != nil {
				return fmt.Errorf("insert log seq %d: %w", r.Seq, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				id, _ := res.LastInsertId()
				if _, err := idx.Exec(id, logSearchText(deviceID, m)); err != nil {
					return fmt.Errorf("index log seq %d: %w", r.Seq, err)
				}
				inserted++
			}
		}
		return nil
	})
	return inserted, err
}

// InsertBreadcrumbs stores GPS breadcrumbs.
func (s *Store) InsertBreadcrumbs(deviceID string, recs []Record) (inserted int, err error) {
	err = s.withTx(func(tx *sql.Tx) error {
		ins, err := tx.Prepare(`INSERT INTO breadcrumbs (device_id, seq, received_at, utc, lat, lon, speed_mph, raw)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(device_id, seq) DO NOTHING`)
		if err != nil {
			return err
		}
		defer ins.Close()
		now := time.Now().Unix()
		for _, r := range recs {
			if r.Lat == nil || r.Lon == nil {
				continue
			}
			var speed any
			if v, ok := rawMap(r.Raw)["speed_mph"].(float64); ok {
				speed = v
			}
			res, err := ins.Exec(deviceID, r.Seq, now, r.UTC, *r.Lat, *r.Lon, speed, nullableRaw(r.Raw))
			if err != nil {
				return fmt.Errorf("insert breadcrumb seq %d: %w", r.Seq, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				inserted++
			}
		}
		return nil
	})
	return inserted, err
}

// InsertHotspotRecords stores Hotspots history, sightings and gateway probe reports.
func (s *Store) InsertHotspotRecords(deviceID string, recs []Record) (inserted int, err error) {
	err = s.withTx(func(tx *sql.Tx) error {
		ins, err := tx.Prepare(`INSERT INTO hotspot_records (device_id, seq, received_at, type, utc, lat, lon, bssid, ssid, rssi, raw)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(device_id, seq) DO NOTHING`)
		if err != nil {
			return err
		}
		defer ins.Close()
		now := time.Now().Unix()
		for _, r := range recs {
			res, err := ins.Exec(deviceID, r.Seq, now, r.Type, r.UTC, r.Lat, r.Lon,
				nullableString(strings.ToLower(r.BSSID)), nullableString(r.SSID), r.RSSI, nullableRaw(r.Raw))
			if err != nil {
				return fmt.Errorf("insert hotspot seq %d: %w", r.Seq, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				inserted++
			}
		}
		return nil
	})
	return inserted, err
}

func nullableRaw(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	return string(raw)
}

// ---------- logs ----------

// LogQuery selects device log lines. Zero values mean "any".
type LogQuery struct {
	DeviceID string
	Text     string // free text, every word must match (prefix match)
	Type     string
	App      string
	From, To int64 // utc bounds, inclusive
	Before   int64 // page backwards: only ids below this
	After    int64 // page forwards: only ids above this (oldest first)
	Limit    int
}

// LogLine is one stored device log line.
type LogLine struct {
	ID       int64           `json:"id"`
	DeviceID string          `json:"device"`
	Seq      int64           `json:"seq"`
	Segment  int64           `json:"segment"`
	Line     int64           `json:"line"`
	UTC      *int64          `json:"utc,omitempty"`
	Type     string          `json:"type,omitempty"`
	App      string          `json:"app,omitempty"`
	Raw      json.RawMessage `json:"raw"`
}

// ftsQuery turns free text into an FTS5 query: each word becomes a quoted
// prefix term, so user input can never be FTS syntax.
func ftsQuery(text string) string {
	words := strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || r == '"' || r == '{' || r == '}' || r == ',' || r == '(' || r == ')'
	})
	terms := make([]string, 0, len(words))
	for _, w := range words {
		w = strings.Trim(w, "'*^")
		if w == "" {
			continue
		}
		terms = append(terms, `"`+strings.ReplaceAll(w, `"`, `""`)+`"*`)
	}
	return strings.Join(terms, " ")
}

// SearchLogs returns matching lines newest first (oldest first with After).
func (s *Store) SearchLogs(q LogQuery) ([]LogLine, error) {
	if q.Limit <= 0 || q.Limit > 1000 {
		q.Limit = 200
	}
	where := []string{"1=1"}
	var args []any
	if fts := ftsQuery(q.Text); fts != "" {
		where = append(where, "l.id IN (SELECT rowid FROM device_logs_fts WHERE device_logs_fts MATCH ?)")
		args = append(args, fts)
	}
	for _, c := range []struct {
		col string
		val string
	}{{"l.device_id", q.DeviceID}, {"l.type", q.Type}, {"l.app", q.App}} {
		if c.val != "" {
			where = append(where, c.col+" = ?")
			args = append(args, c.val)
		}
	}
	if q.From > 0 {
		where = append(where, "l.utc >= ?")
		args = append(args, q.From)
	}
	if q.To > 0 {
		where = append(where, "l.utc <= ?")
		args = append(args, q.To)
	}
	order := "DESC"
	if q.After > 0 {
		where = append(where, "l.id > ?")
		args = append(args, q.After)
		order = "ASC"
	} else if q.Before > 0 {
		where = append(where, "l.id < ?")
		args = append(args, q.Before)
	}
	args = append(args, q.Limit)
	return s.queryLogs(`SELECT l.id, l.device_id, l.seq, l.segment, l.line, l.utc, l.type, l.app, l.raw
		FROM device_logs l WHERE `+strings.Join(where, " AND ")+` ORDER BY l.id `+order+` LIMIT ?`, args...)
}

// LogContext returns the lines around one line of the same device, in
// device order (seq), so a search hit can be read in place.
func (s *Store) LogContext(id int64, before, after int) ([]LogLine, error) {
	var device string
	var seq int64
	if err := s.db.QueryRow(`SELECT device_id, seq FROM device_logs WHERE id = ?`, id).Scan(&device, &seq); err != nil {
		return nil, err
	}
	older, err := s.queryLogs(`SELECT id, device_id, seq, segment, line, utc, type, app, raw FROM device_logs
		WHERE device_id = ? AND seq < ? ORDER BY seq DESC LIMIT ?`, device, seq, before)
	if err != nil {
		return nil, err
	}
	newer, err := s.queryLogs(`SELECT id, device_id, seq, segment, line, utc, type, app, raw FROM device_logs
		WHERE device_id = ? AND seq >= ? ORDER BY seq ASC LIMIT ?`, device, seq, after+1)
	if err != nil {
		return nil, err
	}
	out := make([]LogLine, 0, len(older)+len(newer))
	for i := len(older) - 1; i >= 0; i-- {
		out = append(out, older[i])
	}
	return append(out, newer...), nil
}

func (s *Store) queryLogs(query string, args ...any) ([]LogLine, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogLine{}
	for rows.Next() {
		var l LogLine
		var utc sql.NullInt64
		var typ, app sql.NullString
		var raw string
		if err := rows.Scan(&l.ID, &l.DeviceID, &l.Seq, &l.Segment, &l.Line, &utc, &typ, &app, &raw); err != nil {
			return nil, err
		}
		if utc.Valid {
			v := utc.Int64
			l.UTC = &v
		}
		l.Type, l.App, l.Raw = typ.String, app.String, json.RawMessage(raw)
		out = append(out, l)
	}
	return out, rows.Err()
}

// LogFacet is one value of a facet with its line count.
type LogFacet struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// LogFacets describes what the logs hold: per device, type and app, plus
// the time range, for building search filters.
type LogFacets struct {
	Total   int        `json:"total"`
	Devices []LogFacet `json:"devices"`
	Types   []LogFacet `json:"types"`
	Apps    []LogFacet `json:"apps"`
	First   *int64     `json:"first,omitempty"`
	Last    *int64     `json:"last,omitempty"`
}

func (s *Store) LogFacets() (*LogFacets, error) {
	f := &LogFacets{}
	var first, last sql.NullInt64
	if err := s.db.QueryRow(`SELECT count(*), min(utc), max(utc) FROM device_logs`).Scan(&f.Total, &first, &last); err != nil {
		return nil, err
	}
	if first.Valid {
		f.First, f.Last = &first.Int64, &last.Int64
	}
	for _, c := range []struct {
		col string
		dst *[]LogFacet
	}{{"device_id", &f.Devices}, {"type", &f.Types}, {"app", &f.Apps}} {
		rows, err := s.db.Query(`SELECT ` + c.col + `, count(*) FROM device_logs WHERE ` + c.col + ` IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 200`)
		if err != nil {
			return nil, err
		}
		*c.dst = []LogFacet{}
		for rows.Next() {
			var v LogFacet
			if err := rows.Scan(&v.Value, &v.Count); err != nil {
				rows.Close()
				return nil, err
			}
			*c.dst = append(*c.dst, v)
		}
		rows.Close()
	}
	return f, nil
}

// LogHistogram counts matching lines per time bucket, for the timeline
// above the results. Lines without a time are left out.
func (s *Store) LogHistogram(q LogQuery, buckets int) (start, width int64, counts []int, err error) {
	q.Before, q.After = 0, 0
	where := []string{"l.utc IS NOT NULL"}
	var args []any
	if fts := ftsQuery(q.Text); fts != "" {
		where = append(where, "l.id IN (SELECT rowid FROM device_logs_fts WHERE device_logs_fts MATCH ?)")
		args = append(args, fts)
	}
	for _, c := range []struct{ col, val string }{{"l.device_id", q.DeviceID}, {"l.type", q.Type}, {"l.app", q.App}} {
		if c.val != "" {
			where = append(where, c.col+" = ?")
			args = append(args, c.val)
		}
	}
	if q.From > 0 {
		where = append(where, "l.utc >= ?")
		args = append(args, q.From)
	}
	if q.To > 0 {
		where = append(where, "l.utc <= ?")
		args = append(args, q.To)
	}
	cond := strings.Join(where, " AND ")
	// The range skips the earliest and latest 0.2%: a line written before
	// the device had a GPS or network clock carries a wildly wrong time and
	// would otherwise squeeze every other line into one bucket.
	var n int64
	if err = s.db.QueryRow(`SELECT count(*) FROM device_logs l WHERE `+cond, args...).Scan(&n); err != nil || n == 0 {
		return 0, 0, nil, err
	}
	at := func(offset int64) (v int64, err error) {
		err = s.db.QueryRow(`SELECT l.utc FROM device_logs l WHERE `+cond+` ORDER BY l.utc LIMIT 1 OFFSET ?`,
			append(append([]any{}, args...), offset)...).Scan(&v)
		return v, err
	}
	lo, err := at(n * 2 / 1000)
	if err != nil {
		return 0, 0, nil, err
	}
	hi, err := at(n - 1 - n*2/1000)
	if err != nil {
		return 0, 0, nil, err
	}
	start = lo
	width = (hi-lo)/int64(buckets) + 1
	counts = make([]int, buckets)
	rows, err := s.db.Query(`SELECT (l.utc - ?) / ?, count(*) FROM device_logs l WHERE `+cond+` GROUP BY 1`,
		append([]any{start, width}, args...)...)
	if err != nil {
		return 0, 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b int64
		var n int
		if err := rows.Scan(&b, &n); err != nil {
			return 0, 0, nil, err
		}
		if b >= 0 && b < int64(buckets) {
			counts[b] = n
		}
	}
	return start, width, counts, rows.Err()
}

// ---------- breadcrumbs ----------

// BreadcrumbTrack is one device's breadcrumbs for one UTC day.
type BreadcrumbTrack struct {
	Device string       `json:"device"`
	Day    string       `json:"day"`
	Points [][3]float64 `json:"points"` // lat, lon, utc
}

// BreadcrumbTracks returns every breadcrumb, split into one track per
// device and day.
func (s *Store) BreadcrumbTracks() ([]BreadcrumbTrack, error) {
	rows, err := s.db.Query(`SELECT device_id, coalesce(utc, 0), lat, lon FROM breadcrumbs ORDER BY device_id, utc, seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BreadcrumbTrack{}
	for rows.Next() {
		var dev string
		var utc int64
		var lat, lon float64
		if err := rows.Scan(&dev, &utc, &lat, &lon); err != nil {
			return nil, err
		}
		day := time.Unix(utc, 0).UTC().Format("2006-01-02")
		if n := len(out); n == 0 || out[n-1].Device != dev || out[n-1].Day != day {
			out = append(out, BreadcrumbTrack{Device: dev, Day: day})
		}
		t := &out[len(out)-1]
		t.Points = append(t.Points, [3]float64{lat, lon, float64(utc)})
	}
	return out, rows.Err()
}

// ---------- hotspots ----------

// authModes names ESP-IDF wifi_auth_mode_t values.
var authModes = []string{"Open", "WEP", "WPA", "WPA2", "WPA/WPA2", "WPA2-Enterprise", "WPA3", "WPA2/WPA3", "WAPI", "OWE",
	"WPA3-Enterprise-192", "WPA3-Ext", "WPA3-Ext mixed", "DPP", "WPA3-Enterprise", "WPA2/WPA3-Enterprise"}

func authName(mode int) string {
	if mode >= 0 && mode < len(authModes) {
		return authModes[mode]
	}
	return "mode " + strconv.Itoa(mode)
}

// ipv4 formats an lwIP address (network byte order held in a little-endian u32).
func ipv4(v float64) string {
	u := uint32(v)
	if u == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", u&0xFF, u>>8&0xFF, u>>16&0xFF, u>>24)
}

func macColons(s string) string {
	s = strings.ToLower(s)
	if len(s) != 12 {
		return s
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}

// HotspotIdentity is one validated network identity of a BSSID: a
// characterization, or a compacted summary of several.
type HotspotIdentity struct {
	Device         string   `json:"device"`
	UTC            int64    `json:"utc,omitempty"`
	Kind           string   `json:"kind"` // characterization | summary
	IdentityID     *int64   `json:"identity_id,omitempty"`
	SSID           string   `json:"ssid,omitempty"`
	AuthMode       int      `json:"auth_mode"`
	Auth           string   `json:"auth"`
	Status         string   `json:"status,omitempty"`
	RSSI           *int     `json:"rssi,omitempty"`
	Channel        *int     `json:"channel,omitempty"`
	Gateway        string   `json:"gateway,omitempty"`
	Netmask        string   `json:"netmask,omitempty"`
	DNS            []string `json:"dns,omitempty"`
	GatewayMAC     string   `json:"gateway_mac,omitempty"`
	PublicIP       string   `json:"public_ip,omitempty"`
	Colo           string   `json:"colo,omitempty"`
	CameraEvidence int      `json:"camera_evidence,omitempty"`
	Successes      int      `json:"successes,omitempty"`
	NTPEpoch       *int64   `json:"ntp_epoch,omitempty"`
	NTPDeltaS      *float64 `json:"ntp_delta_s,omitempty"`
	MinLat         *float64 `json:"min_lat,omitempty"`
	MaxLat         *float64 `json:"max_lat,omitempty"`
	MinLon         *float64 `json:"min_lon,omitempty"`
	MaxLon         *float64 `json:"max_lon,omitempty"`
	// LastGreen is the newest check of this identity that confirmed
	// Internet access; the status itself is the latest check's.
	LastGreen int64 `json:"last_green,omitempty"`

	gatewayRaw, netmaskRaw uint32
}

// HotspotSample is one place a BSSID was heard: a history location record
// or a sighting.
type HotspotSample struct {
	Device  string  `json:"device"`
	UTC     int64   `json:"utc,omitempty"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	RSSI    *int    `json:"rssi,omitempty"`
	Channel *int    `json:"channel,omitempty"`
	Source  string  `json:"source"` // history | sighting
}

// GatewayProbe is one saved HEAD probe of a hotspot's DHCP gateway.
type GatewayProbe struct {
	Device string `json:"device"`
	UTC    int64  `json:"utc,omitempty"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
	Server string `json:"server,omitempty"`
	Text   string `json:"text"`
}

// HotspotBSSID is everything known about one validated BSSID.
type HotspotBSSID struct {
	BSSID      string            `json:"bssid"`
	SSID       string            `json:"ssid"`
	AuthMode   int               `json:"auth_mode"`
	Auth       string            `json:"auth"`
	Status     string            `json:"status"`
	Camera     bool              `json:"camera"`
	Successes  int               `json:"successes"`
	LastGreen  int64             `json:"last_green,omitempty"`
	FirstSeen  int64             `json:"first_seen,omitempty"`
	LastSeen   int64             `json:"last_seen,omitempty"`
	BestRSSI   *int              `json:"best_rssi,omitempty"`
	Channel    *int              `json:"channel,omitempty"`
	Lat        *float64          `json:"lat,omitempty"`
	Lon        *float64          `json:"lon,omitempty"`
	Samples    int               `json:"samples"`
	Probes     int               `json:"probes"`
	Devices    []string          `json:"devices"`
	Latest     *HotspotIdentity  `json:"latest,omitempty"`
	Identities []HotspotIdentity `json:"identities,omitempty"`
	Locations  []HotspotSample   `json:"locations,omitempty"`
	Gateway    []GatewayProbe    `json:"gateway_probes,omitempty"`
	Network    string            `json:"network"`
}

// HotspotNetwork is one network: BSSIDs sharing an SSID and security mode
// whose characterizations do not conflict, grouped the way the firmware's
// Hotspots History view groups them.
type HotspotNetwork struct {
	ID         string          `json:"id"`
	SSID       string          `json:"ssid"`
	AuthMode   int             `json:"auth_mode"`
	Auth       string          `json:"auth"`
	Number     int             `json:"number"`   // 1-based among networks sharing SSID and security
	Networks   int             `json:"networks"` // networks sharing SSID and security
	Status     string          `json:"status"`   // best member status
	Camera     bool            `json:"camera"`
	Gateway    string          `json:"gateway,omitempty"`
	Netmask    string          `json:"netmask,omitempty"`
	GatewayMAC string          `json:"gateway_mac,omitempty"`
	PublicIPs  []string        `json:"public_ips,omitempty"`
	Colos      []string        `json:"colos,omitempty"`
	Successes  int             `json:"successes"`
	LastSeen   int64           `json:"last_seen,omitempty"`
	Lat        *float64        `json:"lat,omitempty"`
	Lon        *float64        `json:"lon,omitempty"`
	Members    []*HotspotBSSID `json:"members"`
}

type hotspotRow struct {
	device, typ, bssid, ssid string
	utc                      sql.NullInt64
	lat, lon                 sql.NullFloat64
	rssi                     sql.NullInt64
	raw                      map[string]any
}

func num(m map[string]any, k string) (float64, bool) {
	v, ok := m[k].(float64)
	return v, ok
}
func intPtr(m map[string]any, k string) *int {
	if v, ok := num(m, k); ok {
		i := int(v)
		return &i
	}
	return nil
}
func floatPtr(m map[string]any, k string) *float64 {
	if v, ok := num(m, k); ok {
		return &v
	}
	return nil
}

func identityFrom(r *hotspotRow) HotspotIdentity {
	m := r.raw
	id := HotspotIdentity{Device: r.device, Kind: strings.TrimPrefix(r.typ, HotspotTypeStart), SSID: r.ssid}
	if r.utc.Valid {
		id.UTC = r.utc.Int64
	}
	if v, ok := num(m, "identity_id"); ok {
		i := int64(v)
		id.IdentityID = &i
	}
	if v, ok := num(m, "auth_mode"); ok {
		id.AuthMode = int(v)
	}
	id.Auth = authName(id.AuthMode)
	id.Status, _ = m["status"].(string)
	id.RSSI = intPtr(m, "rssi")
	id.Channel = intPtr(m, "channel")
	if v, ok := num(m, "gateway"); ok {
		id.gatewayRaw, id.Gateway = uint32(v), ipv4(v)
	}
	if v, ok := num(m, "netmask"); ok {
		id.netmaskRaw, id.Netmask = uint32(v), ipv4(v)
	}
	if dns, ok := m["dns"].([]any); ok {
		for _, d := range dns {
			if v, ok := d.(float64); ok && v != 0 {
				id.DNS = append(id.DNS, ipv4(v))
			}
		}
	}
	if s, ok := m["gateway_mac"].(string); ok {
		id.GatewayMAC = macColons(s)
	}
	id.PublicIP, _ = m["public_ip"].(string)
	id.Colo, _ = m["colo"].(string)
	if v, ok := num(m, "camera_evidence"); ok {
		id.CameraEvidence = int(v)
	}
	if v, ok := num(m, "successes"); ok {
		id.Successes = int(v)
	} else {
		id.Successes = 1
	}
	if v, ok := num(m, "ntp_epoch"); ok {
		e := int64(v)
		id.NTPEpoch = &e
	}
	id.NTPDeltaS = floatPtr(m, "ntp_delta_s")
	id.MinLat, id.MaxLat = floatPtr(m, "min_lat"), floatPtr(m, "max_lat")
	id.MinLon, id.MaxLon = floatPtr(m, "min_lon"), floatPtr(m, "max_lon")
	if id.Status == "green" {
		id.LastGreen = id.UTC
	}
	return id
}

func (id *HotspotIdentity) subnetValid() bool { return id.gatewayRaw != 0 && id.netmaskRaw != 0 }

// compatible reports whether two characterizations can be one network
// identity of a BSSID: name and security match, and every network attribute
// known to both agrees. As on the device, a missing attribute is unknown,
// not a contradiction; public IP and colo never decide identity.
func (id *HotspotIdentity) compatible(o *HotspotIdentity) bool {
	if id.SSID != o.SSID || id.AuthMode != o.AuthMode {
		return false
	}
	if id.subnetValid() && o.subnetValid() && (id.gatewayRaw != o.gatewayRaw || id.netmaskRaw != o.netmaskRaw) {
		return false
	}
	return id.GatewayMAC == "" || o.GatewayMAC == "" || id.GatewayMAC == o.GatewayMAC
}

// absorb fills what id does not know from an earlier identity it matches.
func (id *HotspotIdentity) absorb(prev *HotspotIdentity) {
	if !id.subnetValid() && prev.subnetValid() {
		id.gatewayRaw, id.netmaskRaw, id.Gateway, id.Netmask = prev.gatewayRaw, prev.netmaskRaw, prev.Gateway, prev.Netmask
	}
	if id.GatewayMAC == "" {
		id.GatewayMAC = prev.GatewayMAC
	}
	if len(id.DNS) == 0 {
		id.DNS = prev.DNS
	}
	if id.PublicIP == "" {
		id.PublicIP, id.Colo = prev.PublicIP, prev.Colo
	}
	if id.MinLat == nil {
		id.MinLat, id.MaxLat, id.MinLon, id.MaxLon = prev.MinLat, prev.MaxLat, prev.MinLon, prev.MaxLon
	}
	if id.CameraEvidence < prev.CameraEvidence {
		id.CameraEvidence = prev.CameraEvidence
	}
	if id.LastGreen < prev.LastGreen {
		id.LastGreen = prev.LastGreen
	}
}

func statusRank(s string) int {
	switch s {
	case "green":
		return 2
	case "yellow":
		return 1
	}
	return 0
}

// loadHotspots reads every hotspot record, optionally for one BSSID.
func (s *Store) loadHotspots(bssid string) ([]hotspotRow, error) {
	q := `SELECT device_id, type, coalesce(bssid, ''), coalesce(ssid, ''), utc, lat, lon, rssi, coalesce(raw, '{}') FROM hotspot_records`
	var args []any
	if bssid != "" {
		q += ` WHERE bssid = ?`
		args = append(args, bssid)
	}
	rows, err := s.db.Query(q+` ORDER BY utc, seq`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []hotspotRow
	for rows.Next() {
		var r hotspotRow
		var raw string
		if err := rows.Scan(&r.device, &r.typ, &r.bssid, &r.ssid, &r.utc, &r.lat, &r.lon, &r.rssi, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &r.raw)
		if r.raw == nil {
			r.raw = map[string]any{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func parseProbe(r *hotspotRow) GatewayProbe {
	p := GatewayProbe{Device: r.device}
	if r.utc.Valid {
		p.UTC = r.utc.Int64
	}
	p.Name, _ = r.raw["name"].(string)
	p.Text, _ = r.raw["text"].(string)
	for _, line := range strings.Split(p.Text, "\n") {
		line = strings.TrimRight(line, "\r")
		if v, ok := strings.CutPrefix(line, "HTTP status: "); ok {
			p.Status = v
		} else if v, ok := strings.CutPrefix(line, "Server: "); ok && p.Server == "" {
			p.Server = v
		} else if strings.HasPrefix(line, "# transport=") && p.Status == "" {
			for _, f := range strings.Fields(line[2:]) {
				if v, ok := strings.CutPrefix(f, "http_status="); ok && v != "0" {
					p.Status = v
				}
				if v, ok := strings.CutPrefix(f, "transport="); ok && v != "ESP_OK" {
					p.Status = v
				}
			}
		}
	}
	return p
}

// buildHotspots assembles per-BSSID state from raw rows. Only BSSIDs with a
// validated identity are returned; sightings and probes enrich them.
func buildHotspots(rows []hotspotRow, detail bool) map[string]*HotspotBSSID {
	byBSSID := map[string]*HotspotBSSID{}
	identities := map[string][]*HotspotIdentity{}
	var others []*hotspotRow
	for i := range rows {
		r := &rows[i]
		if r.bssid == "" {
			continue
		}
		switch r.typ {
		case "hotspot_characterization", "hotspot_summary":
			id := identityFrom(r)
			if byBSSID[r.bssid] == nil {
				byBSSID[r.bssid] = &HotspotBSSID{BSSID: r.bssid}
			}
			list := identities[r.bssid]
			match := -1
			for j, prev := range list {
				if id.compatible(prev) {
					match = j
					break
				}
			}
			if match < 0 {
				cp := id
				identities[r.bssid] = append(list, &cp)
				continue
			}
			prev := list[match]
			// A summary is the device's compacted state of earlier
			// characterizations (already counted when they arrived), so it
			// replaces them; later characterizations add to it.
			if id.Kind == "summary" {
				if id.Successes < prev.Successes {
					id.Successes = prev.Successes
				}
			} else {
				id.Successes = prev.Successes + 1
			}
			id.absorb(prev)
			cp := id
			list[match] = &cp
		default:
			others = append(others, r)
		}
	}
	for bssid, b := range byBSSID {
		var latest *HotspotIdentity
		for _, id := range identities[bssid] {
			b.Successes += id.Successes
			if latest == nil || id.UTC > latest.UTC {
				latest = id
			}
			if id.CameraEvidence > 0 {
				b.Camera = true
			}
			if id.LastGreen > b.LastGreen {
				b.LastGreen = id.LastGreen
			}
			if detail {
				b.Identities = append(b.Identities, *id)
			}
			b.touch(id.UTC, id.Device)
		}
		// The status is the latest check's, as on the device.
		b.Status = latest.Status
		b.Latest = latest
		b.SSID, b.AuthMode, b.Auth, b.Channel = latest.SSID, latest.AuthMode, latest.Auth, latest.Channel
		sort.Slice(b.Identities, func(i, j int) bool { return b.Identities[i].UTC > b.Identities[j].UTC })
	}
	sums := map[string]*[3]float64{}
	for _, r := range others {
		b := byBSSID[r.bssid]
		if b == nil {
			continue
		}
		var utc int64
		if r.utc.Valid {
			utc = r.utc.Int64
		}
		if r.typ == "hotspot_gateway_probe" {
			b.Probes++
			b.touch(utc, r.device)
			if detail {
				b.Gateway = append(b.Gateway, parseProbe(r))
			}
			continue
		}
		if !r.lat.Valid || !r.lon.Valid {
			continue
		}
		b.Samples++
		b.touch(utc, r.device)
		if r.rssi.Valid {
			v := int(r.rssi.Int64)
			if b.BestRSSI == nil || v > *b.BestRSSI {
				b.BestRSSI = &v
			}
		}
		if ch := intPtr(r.raw, "channel"); ch != nil && b.Channel == nil {
			b.Channel = ch
		}
		sum := sums[r.bssid]
		if sum == nil {
			sum = &[3]float64{}
			sums[r.bssid] = sum
		}
		sum[0] += r.lat.Float64
		sum[1] += r.lon.Float64
		sum[2]++
		if detail {
			src := "sighting"
			if r.typ == "hotspot_location" {
				src = "history"
			}
			sample := HotspotSample{Device: r.device, UTC: utc, Lat: r.lat.Float64, Lon: r.lon.Float64, Source: src,
				Channel: intPtr(r.raw, "channel")}
			if r.rssi.Valid {
				v := int(r.rssi.Int64)
				sample.RSSI = &v
			}
			b.Locations = append(b.Locations, sample)
		}
	}
	for bssid, b := range byBSSID {
		if sum := sums[bssid]; sum != nil {
			lat, lon := sum[0]/sum[2], sum[1]/sum[2]
			b.Lat, b.Lon = &lat, &lon
		} else if l := b.Latest; l != nil && l.MinLat != nil && l.MaxLat != nil && l.MinLon != nil && l.MaxLon != nil {
			lat, lon := (*l.MinLat+*l.MaxLat)/2, (*l.MinLon+*l.MaxLon)/2
			b.Lat, b.Lon = &lat, &lon
		}
		sort.Strings(b.Devices)
		if detail {
			sort.Slice(b.Locations, func(i, j int) bool { return b.Locations[i].UTC > b.Locations[j].UTC })
			sort.Slice(b.Gateway, func(i, j int) bool { return b.Gateway[i].UTC > b.Gateway[j].UTC })
		}
	}
	return byBSSID
}

func (b *HotspotBSSID) touch(utc int64, device string) {
	if utc > 0 {
		if b.FirstSeen == 0 || utc < b.FirstSeen {
			b.FirstSeen = utc
		}
		if utc > b.LastSeen {
			b.LastSeen = utc
		}
	}
	for _, d := range b.Devices {
		if d == device {
			return
		}
	}
	b.Devices = append(b.Devices, device)
}

// groupHotspots partitions BSSIDs into networks: first by SSID and security
// mode, then, within each, splitting only on conflicting evidence, as the
// firmware's characterization_grouping does (without saved profiles, which
// never leave the device):
//  1. Members with subnet and gateway MAC define networks exactly.
//  2. Members with only a subnet join the nearest network with that subnet,
//     or start one.
//  3. Members with only a gateway MAC join a network with that MAC, or start one.
//  4. Members without evidence join the nearest network, else the largest.
func groupHotspots(all map[string]*HotspotBSSID) []*HotspotNetwork {
	groups := map[string][]*HotspotBSSID{}
	for _, b := range all {
		k := fmt.Sprintf("%s\x00%d", b.SSID, b.AuthMode)
		groups[k] = append(groups[k], b)
	}
	var out []*HotspotNetwork
	for _, members := range groups {
		sort.Slice(members, func(i, j int) bool { return members[i].BSSID < members[j].BSSID })
		type cluster struct {
			gw, mask uint32
			mac      string
			members  []*HotspotBSSID
			evidence int
			lat, lon float64
			located  int
		}
		var clusters []*cluster
		add := func(c *cluster, b *HotspotBSSID, evidence bool) {
			c.members = append(c.members, b)
			if !evidence {
				return
			}
			c.evidence++
			if b.Lat != nil {
				c.lat += *b.Lat
				c.lon += *b.Lon
				c.located++
			}
		}
		choose := func(b *HotspotBSSID, filter func(*cluster) bool) *cluster {
			var nearest, largest *cluster
			best := math.Inf(1)
			for _, c := range clusters {
				if filter != nil && !filter(c) {
					continue
				}
				if largest == nil || c.evidence > largest.evidence {
					largest = c
				}
				if b.Lat == nil || c.located == 0 {
					continue
				}
				if d := distanceM(*b.Lat, *b.Lon, c.lat/float64(c.located), c.lon/float64(c.located)); d < best {
					best, nearest = d, c
				}
			}
			if nearest != nil {
				return nearest
			}
			return largest
		}
		placed := map[*HotspotBSSID]bool{}
		for _, b := range members {
			id := b.Latest
			if !id.subnetValid() || id.GatewayMAC == "" {
				continue
			}
			var target *cluster
			for _, c := range clusters {
				if c.gw == id.gatewayRaw && c.mask == id.netmaskRaw && c.mac == id.GatewayMAC {
					target = c
					break
				}
			}
			if target == nil {
				target = &cluster{gw: id.gatewayRaw, mask: id.netmaskRaw, mac: id.GatewayMAC}
				clusters = append(clusters, target)
			}
			add(target, b, true)
			placed[b] = true
		}
		for _, b := range members {
			id := b.Latest
			if placed[b] || !id.subnetValid() {
				continue
			}
			target := choose(b, func(c *cluster) bool { return c.gw == id.gatewayRaw && c.mask == id.netmaskRaw })
			if target == nil {
				target = &cluster{gw: id.gatewayRaw, mask: id.netmaskRaw}
				clusters = append(clusters, target)
			}
			add(target, b, true)
			placed[b] = true
		}
		for _, b := range members {
			id := b.Latest
			if placed[b] || id.GatewayMAC == "" {
				continue
			}
			var target *cluster
			for _, c := range clusters {
				if c.mac == id.GatewayMAC {
					target = c
					break
				}
			}
			if target == nil {
				target = &cluster{mac: id.GatewayMAC}
				clusters = append(clusters, target)
			}
			add(target, b, true)
			placed[b] = true
		}
		for _, b := range members {
			if placed[b] {
				continue
			}
			target := choose(b, nil)
			if target == nil {
				target = &cluster{}
				clusters = append(clusters, target)
			}
			add(target, b, false)
		}
		sort.SliceStable(clusters, func(i, j int) bool { return len(clusters[i].members) > len(clusters[j].members) })
		for i, c := range clusters {
			first := c.members[0]
			n := &HotspotNetwork{SSID: first.SSID, AuthMode: first.AuthMode, Auth: first.Auth, Number: i + 1, Networks: len(clusters),
				Members: c.members, Gateway: ipv4(float64(c.gw)), Netmask: ipv4(float64(c.mask)), GatewayMAC: c.mac}
			var lat, lon float64
			var located int
			ips, colos := map[string]bool{}, map[string]bool{}
			for _, m := range c.members {
				if statusRank(m.Status) > statusRank(n.Status) {
					n.Status = m.Status
				}
				n.Camera = n.Camera || m.Camera
				n.Successes += m.Successes
				if m.LastSeen > n.LastSeen {
					n.LastSeen = m.LastSeen
				}
				if m.Lat != nil {
					lat += *m.Lat
					lon += *m.Lon
					located++
				}
				if m.Latest.PublicIP != "" {
					ips[m.Latest.PublicIP] = true
				}
				if m.Latest.Colo != "" {
					colos[m.Latest.Colo] = true
				}
			}
			if located > 0 {
				lat, lon = lat/float64(located), lon/float64(located)
				n.Lat, n.Lon = &lat, &lon
			}
			n.PublicIPs, n.Colos = sortedKeys(ips), sortedKeys(colos)
			sort.Slice(n.Members, func(i, j int) bool {
				a, b := n.Members[i], n.Members[j]
				if statusRank(a.Status) != statusRank(b.Status) {
					return statusRank(a.Status) > statusRank(b.Status)
				}
				return a.LastSeen > b.LastSeen
			})
			n.ID = n.Members[0].BSSID
			for _, m := range n.Members {
				m.Network = n.ID
				if m.BSSID < n.ID {
					n.ID = m.BSSID
				}
			}
			for _, m := range n.Members {
				m.Network = n.ID
			}
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func distanceM(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371000.0
	p1, p2 := lat1*math.Pi/180, lat2*math.Pi/180
	dp, dl := (lat2-lat1)*math.Pi/180, (lon2-lon1)*math.Pi/180
	a := math.Sin(dp/2)*math.Sin(dp/2) + math.Cos(p1)*math.Cos(p2)*math.Sin(dl/2)*math.Sin(dl/2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(a)))
}

// HotspotOverview is the Hotspots tab: every validated network and how
// much else (unvalidated sightings) was heard.
type HotspotOverview struct {
	Networks           []*HotspotNetwork `json:"networks"`
	UncheckedBSSIDs    int               `json:"unchecked_bssids"`
	UncheckedSightings int               `json:"unchecked_sightings"`
}

// HotspotNetworks groups every validated hotspot BSSID into networks.
func (s *Store) HotspotNetworks() (*HotspotOverview, error) {
	rows, err := s.loadHotspots("")
	if err != nil {
		return nil, err
	}
	all := buildHotspots(rows, false)
	ov := &HotspotOverview{Networks: groupHotspots(all)}
	unchecked := map[string]bool{}
	for i := range rows {
		if rows[i].typ == "hotspot_observation" && all[rows[i].bssid] == nil {
			unchecked[rows[i].bssid] = true
			ov.UncheckedSightings++
		}
	}
	ov.UncheckedBSSIDs = len(unchecked)
	if ov.Networks == nil {
		ov.Networks = []*HotspotNetwork{}
	}
	return ov, nil
}

// HotspotDetail returns one BSSID in full plus the network it belongs to.
// A BSSID only ever sighted (never validated) is returned with its samples
// and no identity.
func (s *Store) HotspotDetail(bssid string) (*HotspotBSSID, *HotspotNetwork, error) {
	rows, err := s.loadHotspots("")
	if err != nil {
		return nil, nil, err
	}
	all := buildHotspots(rows, false)
	var network *HotspotNetwork
	for _, n := range groupHotspots(all) {
		for _, m := range n.Members {
			if m.BSSID == bssid {
				network = n
			}
		}
	}
	own, err := s.loadHotspots(bssid)
	if err != nil {
		return nil, nil, err
	}
	detail := buildHotspots(own, true)[bssid]
	if detail == nil {
		// Only sighted: report its samples alone.
		detail = &HotspotBSSID{BSSID: bssid}
		for i := range own {
			r := &own[i]
			if r.ssid != "" {
				detail.SSID = r.ssid
			}
			if v, ok := num(r.raw, "auth_mode"); ok {
				detail.AuthMode, detail.Auth = int(v), authName(int(v))
			}
			if !r.lat.Valid {
				continue
			}
			var utc int64
			if r.utc.Valid {
				utc = r.utc.Int64
			}
			detail.touch(utc, r.device)
			sample := HotspotSample{Device: r.device, UTC: utc, Lat: r.lat.Float64, Lon: r.lon.Float64, Source: "sighting", Channel: intPtr(r.raw, "channel")}
			if r.rssi.Valid {
				v := int(r.rssi.Int64)
				sample.RSSI = &v
				if detail.BestRSSI == nil || v > *detail.BestRSSI {
					detail.BestRSSI = &v
				}
			}
			detail.Locations = append(detail.Locations, sample)
			detail.Samples++
		}
		if len(own) == 0 {
			return nil, nil, sql.ErrNoRows
		}
		sort.Slice(detail.Locations, func(i, j int) bool { return detail.Locations[i].UTC > detail.Locations[j].UTC })
	} else if network != nil {
		detail.Network = network.ID
	}
	return detail, network, nil
}

// DeviceDataCounts says how much of each kind a device has uploaded, for
// the admin device list.
type DeviceDataCounts struct {
	Logs, Breadcrumbs, Hotspot, Lora, Audio int
	LastLog                                 *time.Time
}

func (s *Store) DeviceDataCounts() (map[string]DeviceDataCounts, error) {
	out := map[string]DeviceDataCounts{}
	for _, q := range []struct {
		sql string
		set func(*DeviceDataCounts, int, sql.NullInt64)
	}{
		{`SELECT device_id, count(*), max(utc) FROM device_logs GROUP BY 1`, func(c *DeviceDataCounts, n int, last sql.NullInt64) {
			c.Logs = n
			if last.Valid {
				t := time.Unix(last.Int64, 0)
				c.LastLog = &t
			}
		}},
		{`SELECT device_id, count(*), NULL FROM breadcrumbs GROUP BY 1`, func(c *DeviceDataCounts, n int, _ sql.NullInt64) { c.Breadcrumbs = n }},
		{`SELECT device_id, count(*), NULL FROM hotspot_records GROUP BY 1`, func(c *DeviceDataCounts, n int, _ sql.NullInt64) { c.Hotspot = n }},
		{`SELECT device_id, count(*), NULL FROM lora_packets GROUP BY 1`, func(c *DeviceDataCounts, n int, _ sql.NullInt64) { c.Lora = n }},
		{`SELECT device_id, count(*), NULL FROM audio_imports GROUP BY 1`, func(c *DeviceDataCounts, n int, _ sql.NullInt64) { c.Audio = n }},
	} {
		rows, err := s.db.Query(q.sql)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var dev string
			var n int
			var last sql.NullInt64
			if err := rows.Scan(&dev, &n, &last); err != nil {
				rows.Close()
				return nil, err
			}
			c := out[dev]
			q.set(&c, n, last)
			out[dev] = c
		}
		rows.Close()
	}
	return out, nil
}
