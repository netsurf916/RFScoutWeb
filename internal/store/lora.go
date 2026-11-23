package store

// LoRa packets heard by a device's passive 915 MHz scanner. Each arrives
// through POST /v1/records as a "lora_packet" record whose raw is the
// device's journal line; it is kept in lora_packets and folded into one
// lora_nodes row per transmitter (a Meshtastic node or a LoRaWAN device)
// as it arrives. Nothing here reaches the surveillance tables.
//
// Every string in a journal line came over the air from a stranger's
// radio: identifiers are validated against their expected shape, and free
// text (node names, hardware model) is stripped of control characters and
// truncated. The map still escapes all of it.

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
	"unicode/utf8"

	"github.com/netsurf916/RFScoutWeb/internal/geo"
)

// LoraTypeStart prefixes every LoRa record type ("lora_packet").
const LoraTypeStart = "lora_"

const (
	LoraMeshtastic = "meshtastic"
	LoraLoRaWAN    = "lorawan"

	maxLoraText = 64 // runes kept of a node name, hardware model or role

	// loraRepeatWindow is how close in time (seconds) two Meshtastic
	// packets with the same sender and packet id must be for the later
	// one to count as a repeat: the same message rebroadcast by a relay,
	// or heard by a second receiver. Packet ids are random, so a match
	// further apart is a new message.
	loraRepeatWindow = 600
)

// loraPacket is what one journal line says about its transmitter.
type loraPacket struct {
	proto, key, id string
	msgKey         string // "<sender>:<packet id>" of a Meshtastic packet, for spotting repeats
	utc            int64  // when it was heard: record utc, line utc, or arrival
	rssi           *int
	hops           *int
	port, mtype    string
	longName       string
	shortName      string
	hwModel, role  string
	nodeLat        *float64
	nodeLon        *float64
	nodeAlt        *float64
	precisionBits  *int
	battery        *float64
	voltage        *float64
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}

// meshtasticID normalizes a Meshtastic node number written "!a1b2c3d4".
func meshtasticID(v any) (string, bool) {
	s, _ := v.(string)
	s = strings.ToLower(strings.TrimSpace(s))
	h, ok := strings.CutPrefix(s, "!")
	if !ok || len(h) > 8 || !isHex(h) {
		return "", false
	}
	if h == "ffffffff" { // broadcast, never a sender
		return "", false
	}
	return "!" + strings.Repeat("0", 8-len(h)) + h, true
}

// loraHexID validates a LoRaWAN DevAddr (8 hex digits) or EUI (16).
func loraHexID(v any, digits int) (string, bool) {
	s, _ := v.(string)
	s = strings.TrimSpace(s)
	if len(s) != digits || !isHex(s) {
		return "", false
	}
	return strings.ToUpper(s), true
}

// cleanLoraText keeps an over-the-air string printable and short. A
// number (some builds report hw_model or role by enum value) is kept as
// its decimal form.
func cleanLoraText(v any) string {
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case float64:
		if t != math.Trunc(t) || math.Abs(t) > 1e9 {
			return ""
		}
		return strconv.FormatInt(int64(t), 10)
	default:
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			continue
		}
		if n == maxLoraText {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func finite(m map[string]any, k string) *float64 {
	if v, ok := m[k].(float64); ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
		return &v
	}
	return nil
}

func boundedInt(m map[string]any, k string, lo, hi int) *int {
	if v := finite(m, k); v != nil && *v >= float64(lo) && *v <= float64(hi) {
		i := int(*v)
		return &i
	}
	return nil
}

// validPosition rejects missing, out-of-range and null-island positions;
// Meshtastic sends 0,0 when a node has no fix.
func validPosition(lat, lon *float64) bool {
	return lat != nil && lon != nil && math.Abs(*lat) <= 90 && math.Abs(*lon) <= 180 && (*lat != 0 || *lon != 0)
}

// parseLoraPacket reads the transmitter out of one journal line. key is
// empty when the line names none (an undecodable "unknown" packet).
func parseLoraPacket(m map[string]any, utc int64, rssi *int) loraPacket {
	p := loraPacket{utc: utc, rssi: rssi}
	p.proto, _ = m["proto"].(string)
	switch p.proto {
	case LoraMeshtastic:
		id, ok := meshtasticID(m["from"])
		if !ok {
			return p
		}
		p.key, p.id = LoraMeshtastic+":"+id, id
		if v := finite(m, "id"); v != nil && *v > 0 && *v <= math.MaxUint32 && *v == math.Trunc(*v) {
			p.msgKey = id + ":" + strconv.FormatUint(uint64(*v), 10)
		}
		start, limit := boundedInt(m, "hop_start", 0, 7), boundedInt(m, "hop_limit", 0, 7)
		if start != nil && limit != nil && *start >= *limit {
			h := *start - *limit
			p.hops = &h
		}
		p.port = cleanLoraText(m["port_name"])
		p.longName = cleanLoraText(m["long_name"])
		p.shortName = cleanLoraText(m["short_name"])
		p.hwModel = cleanLoraText(m["hw_model"])
		p.role = cleanLoraText(m["role"])
		if lat, lon := finite(m, "node_lat"), finite(m, "node_lon"); validPosition(lat, lon) {
			p.nodeLat, p.nodeLon = lat, lon
			p.nodeAlt = finite(m, "node_alt")
			p.precisionBits = boundedInt(m, "precision_bits", 0, 32)
		}
		if v := finite(m, "battery"); v != nil && *v >= 0 && *v <= 101 {
			p.battery = v
		}
		if v := finite(m, "voltage"); v != nil && *v >= 0 && *v <= 100 {
			p.voltage = v
		}
	case LoraLoRaWAN:
		p.mtype = cleanLoraText(m["mtype"])
		if id, ok := loraHexID(m["dev_addr"], 8); ok {
			p.key, p.id = LoraLoRaWAN+":addr:"+id, id
		} else if id, ok := loraHexID(m["dev_eui"], 16); ok {
			p.key, p.id = LoraLoRaWAN+":eui:"+id, id
		}
	default:
		p.proto = "unknown"
	}
	return p
}

// LoraNode is one LoRa transmitter and everything heard from it.
type LoraNode struct {
	Key           string   `json:"key"`
	Protocol      string   `json:"protocol"`
	ID            string   `json:"id"`
	LongName      string   `json:"long_name,omitempty"`
	ShortName     string   `json:"short_name,omitempty"`
	HWModel       string   `json:"hw_model,omitempty"`
	Role          string   `json:"role,omitempty"`
	NodeLat       *float64 `json:"node_lat,omitempty"` // self-reported
	NodeLon       *float64 `json:"node_lon,omitempty"`
	NodeAlt       *float64 `json:"node_alt,omitempty"`
	PrecisionBits *int     `json:"precision_bits,omitempty"`
	PosUTC        int64    `json:"pos_utc,omitempty"`
	FirstHeard    int64    `json:"first_heard,omitempty"`
	LastHeard     int64    `json:"last_heard,omitempty"`
	Packets       int      `json:"packets"`
	BestRSSI      *int     `json:"best_rssi,omitempty"`
	LastHops      *int     `json:"last_hops,omitempty"`
	MinHops       *int     `json:"min_hops,omitempty"`
	LastPort      string   `json:"last_port,omitempty"`
	Battery       *float64 `json:"battery,omitempty"`
	Voltage       *float64 `json:"voltage,omitempty"`
	MType         string   `json:"mtype,omitempty"`

	// Where the map places it: "reported" (its own position report) or
	// "estimated" (from the observer positions that heard it). Unset when
	// it was never heard by an observer with a fix and reported nothing.
	Placement    string         `json:"placement,omitempty"`
	Lat          *float64       `json:"lat,omitempty"`
	Lon          *float64       `json:"lon,omitempty"`
	RadiusMeters float64        `json:"radius_meters,omitempty"`
	Observers    []LoraObserver `json:"observers"`

	infoUTC int64
	dirty   bool
}

// LoraObserver is one place (rounded to about 10 m) where a receiver
// heard a node.
type LoraObserver struct {
	Lat       float64 `json:"lat"`
	Lon       float64 `json:"lon"`
	BestRSSI  *int    `json:"best_rssi,omitempty"`
	Packets   int     `json:"packets"`
	LastHeard int64   `json:"last_heard,omitempty"`
}

// apply folds one packet into the node. The newest packet decides the
// "latest" fields whatever order lines arrive in.
func (n *LoraNode) apply(p *loraPacket) {
	n.dirty = true
	newest := p.utc >= n.LastHeard
	n.Packets++
	if p.utc > 0 {
		if n.FirstHeard == 0 || p.utc < n.FirstHeard {
			n.FirstHeard = p.utc
		}
		if p.utc > n.LastHeard {
			n.LastHeard = p.utc
		}
	}
	if p.rssi != nil && (n.BestRSSI == nil || *p.rssi > *n.BestRSSI) {
		v := *p.rssi
		n.BestRSSI = &v
	}
	if p.hops != nil {
		if n.MinHops == nil || *p.hops < *n.MinHops {
			v := *p.hops
			n.MinHops = &v
		}
		if newest || n.LastHops == nil {
			v := *p.hops
			n.LastHops = &v
		}
	}
	if newest {
		if p.port != "" {
			n.LastPort = p.port
		}
		if p.mtype != "" {
			n.MType = p.mtype
		}
		if p.battery != nil {
			n.Battery = p.battery
		}
		if p.voltage != nil {
			n.Voltage = p.voltage
		}
	}
	if (p.longName != "" || p.shortName != "" || p.hwModel != "" || p.role != "") && p.utc >= n.infoUTC {
		n.infoUTC = p.utc
		for _, f := range []struct {
			dst *string
			v   string
		}{
			{&n.LongName, p.longName}, {&n.ShortName, p.shortName}, {&n.HWModel, p.hwModel}, {&n.Role, p.role},
		} {
			if f.v != "" {
				*f.dst = f.v
			}
		}
	}
	if p.nodeLat != nil && p.utc >= n.PosUTC {
		n.PosUTC = p.utc
		n.NodeLat, n.NodeLon, n.NodeAlt, n.PrecisionBits = p.nodeLat, p.nodeLon, p.nodeAlt, p.precisionBits
	}
}

const loraNodeColumns = `node_key, protocol, node_id, coalesce(long_name, ''), coalesce(short_name, ''), coalesce(hw_model, ''),
	coalesce(role, ''), coalesce(info_utc, 0), node_lat, node_lon, node_alt, precision_bits, coalesce(pos_utc, 0),
	coalesce(first_heard, 0), coalesce(last_heard, 0), packets, best_rssi, last_hops, min_hops, coalesce(last_port, ''),
	battery, voltage, coalesce(mtype, '')`

type rowScanner interface{ Scan(dest ...any) error }

func scanLoraNode(r rowScanner) (*LoraNode, error) {
	n := &LoraNode{}
	var lat, lon, alt, battery, voltage sql.NullFloat64
	var prec, best, lastHops, minHops sql.NullInt64
	if err := r.Scan(&n.Key, &n.Protocol, &n.ID, &n.LongName, &n.ShortName, &n.HWModel, &n.Role, &n.infoUTC,
		&lat, &lon, &alt, &prec, &n.PosUTC, &n.FirstHeard, &n.LastHeard, &n.Packets, &best, &lastHops, &minHops,
		&n.LastPort, &battery, &voltage, &n.MType); err != nil {
		return nil, err
	}
	f := func(v sql.NullFloat64) *float64 {
		if !v.Valid {
			return nil
		}
		x := v.Float64
		return &x
	}
	i := func(v sql.NullInt64) *int {
		if !v.Valid {
			return nil
		}
		x := int(v.Int64)
		return &x
	}
	n.NodeLat, n.NodeLon, n.NodeAlt, n.Battery, n.Voltage = f(lat), f(lon), f(alt), f(battery), f(voltage)
	n.PrecisionBits, n.BestRSSI, n.LastHops, n.MinHops = i(prec), i(best), i(lastHops), i(minHops)
	return n, nil
}

// loraNodeCache holds the nodes one transaction touches.
type loraNodeCache struct {
	tx    *sql.Tx
	nodes map[string]*LoraNode
}

func (c *loraNodeCache) get(p *loraPacket) (*LoraNode, error) {
	if n := c.nodes[p.key]; n != nil {
		return n, nil
	}
	n, err := scanLoraNode(c.tx.QueryRow(`SELECT `+loraNodeColumns+` FROM lora_nodes WHERE node_key = ?`, p.key))
	if err == sql.ErrNoRows {
		n, err = &LoraNode{Key: p.key, Protocol: p.proto, ID: p.id}, nil
	}
	if err != nil {
		return nil, err
	}
	c.nodes[p.key] = n
	return n, nil
}

func (c *loraNodeCache) flush() error {
	stmt, err := c.tx.Prepare(`INSERT OR REPLACE INTO lora_nodes (node_key, protocol, node_id, long_name, short_name,
		hw_model, role, info_utc, node_lat, node_lon, node_alt, precision_bits, pos_utc, first_heard, last_heard, packets,
		best_rssi, last_hops, min_hops, last_port, battery, voltage, mtype)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, n := range c.nodes {
		if !n.dirty {
			continue
		}
		if _, err := stmt.Exec(n.Key, n.Protocol, n.ID, nullableString(n.LongName), nullableString(n.ShortName),
			nullableString(n.HWModel), nullableString(n.Role), n.infoUTC, n.NodeLat, n.NodeLon, n.NodeAlt, n.PrecisionBits,
			n.PosUTC, n.FirstHeard, n.LastHeard, n.Packets, n.BestRSSI, n.LastHops, n.MinHops, nullableString(n.LastPort),
			n.Battery, n.Voltage, nullableString(n.MType)); err != nil {
			return fmt.Errorf("store lora node %s: %w", n.Key, err)
		}
	}
	return nil
}

// InsertLoraRecords stores LoRa packets, skipping any (device_id, seq)
// already on file, and folds each new one into its transmitter's node. A
// repeat of a Meshtastic message already stored (see loraRepeatWindow) is
// kept, marked is_repeat, and folded into nothing.
func (s *Store) InsertLoraRecords(deviceID string, recs []Record) (inserted int, err error) {
	err = s.withTx(func(tx *sql.Tx) error {
		ins, err := tx.Prepare(`INSERT INTO lora_packets (device_id, seq, received_at, utc, lat, lon, rssi, proto, node_key, msg_key, is_repeat, raw)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(device_id, seq) DO NOTHING`)
		if err != nil {
			return err
		}
		defer ins.Close()
		seen, err := tx.Prepare(`SELECT EXISTS (SELECT 1 FROM lora_packets WHERE msg_key = ? AND is_repeat = 0
			AND abs(coalesce(utc, received_at) - ?) <= ?)`)
		if err != nil {
			return err
		}
		defer seen.Close()
		cache := &loraNodeCache{tx: tx, nodes: map[string]*LoraNode{}}
		now := time.Now().Unix()
		for _, r := range recs {
			m := rawMap(r.Raw)
			if m == nil {
				m = map[string]any{}
			}
			utc := r.UTC
			if utc == nil {
				if v := finite(m, "utc"); v != nil && *v > 0 {
					u := int64(*v)
					utc = &u
				}
			}
			lat, lon := r.Lat, r.Lon
			if lat == nil || lon == nil {
				lat, lon = finite(m, "lat"), finite(m, "lon")
			}
			if !validPosition(lat, lon) {
				lat, lon = nil, nil
			}
			rssi := r.RSSI
			if rssi == nil {
				rssi = boundedInt(m, "rssi", -200, 50)
			}
			heard := now
			if utc != nil {
				heard = *utc
			}
			p := parseLoraPacket(m, heard, rssi)
			repeat := false
			if p.msgKey != "" {
				if err := seen.QueryRow(p.msgKey, heard, loraRepeatWindow).Scan(&repeat); err != nil {
					return err
				}
			}
			res, err := ins.Exec(deviceID, r.Seq, now, utc, lat, lon, rssi, p.proto, nullableString(p.key),
				nullableString(p.msgKey), repeat, nullableRaw(r.Raw))
			if err != nil {
				return fmt.Errorf("insert lora seq %d: %w", r.Seq, err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}
			inserted++
			if p.key == "" || repeat {
				continue
			}
			node, err := cache.get(&p)
			if err != nil {
				return err
			}
			node.apply(&p)
		}
		return cache.flush()
	})
	return inserted, err
}

// rebuildLoraNodes derives lora_nodes (and each packet's node_key,
// msg_key and is_repeat) again from every stored packet, in arrival
// order. Open runs it when the table is empty but attributed packets
// exist, so dropping lora_nodes rebuilds it, and when packets predate
// msg_key.
func (s *Store) rebuildLoraNodes() error {
	return s.withTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM lora_nodes`); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT id, coalesce(utc, received_at), rssi, coalesce(raw, '{}') FROM lora_packets ORDER BY id`)
		if err != nil {
			return err
		}
		type pkt struct {
			id int64
			p  loraPacket
		}
		var all []pkt
		for rows.Next() {
			var id, heard int64
			var rssi sql.NullInt64
			var raw string
			if err := rows.Scan(&id, &heard, &rssi, &raw); err != nil {
				rows.Close()
				return err
			}
			var r *int
			if rssi.Valid {
				v := int(rssi.Int64)
				r = &v
			}
			all = append(all, pkt{id, parseLoraPacket(rawMap(json.RawMessage(raw)), heard, r)})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		upd, err := tx.Prepare(`UPDATE lora_packets SET proto = ?, node_key = ?, msg_key = ?, is_repeat = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		defer upd.Close()
		cache := &loraNodeCache{tx: tx, nodes: map[string]*LoraNode{}}
		heardAt := map[string][]int64{} // msg_key -> when each original was heard
		for i := range all {
			p := &all[i].p
			repeat := false
			if p.msgKey != "" {
				for _, t := range heardAt[p.msgKey] {
					if d := p.utc - t; d >= -loraRepeatWindow && d <= loraRepeatWindow {
						repeat = true
						break
					}
				}
				if !repeat {
					heardAt[p.msgKey] = append(heardAt[p.msgKey], p.utc)
				}
			}
			if _, err := upd.Exec(p.proto, nullableString(p.key), nullableString(p.msgKey), repeat, all[i].id); err != nil {
				return err
			}
			if p.key == "" || repeat {
				continue
			}
			node, err := cache.get(p)
			if err != nil {
				return err
			}
			node.apply(p)
		}
		return cache.flush()
	})
}

func (s *Store) migrateLora() error {
	if err := ensureColumn(s.db, "lora_packets", "msg_key", "TEXT"); err != nil {
		return err
	}
	if err := ensureColumn(s.db, "lora_packets", "is_repeat", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_lora_packets_msg ON lora_packets(msg_key)`); err != nil {
		return err
	}
	var nodes int
	var attributed, unkeyed bool
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM lora_nodes),
		EXISTS (SELECT 1 FROM lora_packets WHERE node_key IS NOT NULL),
		EXISTS (SELECT 1 FROM lora_packets WHERE proto = 'meshtastic' AND msg_key IS NULL
			AND CASE WHEN json_valid(raw) THEN json_extract(raw, '$.id') END > 0)`).Scan(&nodes, &attributed, &unkeyed); err != nil {
		return err
	}
	if (nodes == 0 && attributed) || unkeyed {
		return s.rebuildLoraNodes()
	}
	return nil
}

// LoraOverview is the map's LoRa layer: every node, placed where possible.
type LoraOverview struct {
	Nodes        []*LoraNode `json:"nodes"`
	Packets      int         `json:"packets"`      // excluding repeats
	Unattributed int         `json:"unattributed"` // packets no node could be read from
	Repeats      int         `json:"repeats"`      // Meshtastic messages heard again (relayed, or by another receiver)
}

// LoraNodes returns every LoRa node, newest first. A Meshtastic node with
// a position report is placed there; any other node is placed at the
// signal-weighted centroid of the observer positions that heard it.
func (s *Store) LoraNodes() (*LoraOverview, error) {
	ov := &LoraOverview{Nodes: []*LoraNode{}}
	if err := s.db.QueryRow(`SELECT count(*) FILTER (WHERE is_repeat = 0),
		count(*) FILTER (WHERE is_repeat = 0 AND node_key IS NULL), count(*) FILTER (WHERE is_repeat <> 0)
		FROM lora_packets`).Scan(&ov.Packets, &ov.Unattributed, &ov.Repeats); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT ` + loraNodeColumns + ` FROM lora_nodes ORDER BY last_heard DESC, node_key`)
	if err != nil {
		return nil, err
	}
	byKey := map[string]*LoraNode{}
	for rows.Next() {
		n, err := scanLoraNode(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		n.Observers = []LoraObserver{}
		byKey[n.Key] = n
		ov.Nodes = append(ov.Nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	obs, err := s.db.Query(`SELECT node_key, round(lat, 4), round(lon, 4), max(rssi), count(*), max(coalesce(utc, received_at))
		FROM lora_packets WHERE node_key IS NOT NULL AND is_repeat = 0 AND lat IS NOT NULL AND lon IS NOT NULL GROUP BY 1, 2, 3`)
	if err != nil {
		return nil, err
	}
	defer obs.Close()
	for obs.Next() {
		var key string
		var o LoraObserver
		var rssi sql.NullInt64
		if err := obs.Scan(&key, &o.Lat, &o.Lon, &rssi, &o.Packets, &o.LastHeard); err != nil {
			return nil, err
		}
		if rssi.Valid {
			v := int(rssi.Int64)
			o.BestRSSI = &v
		}
		if n := byKey[key]; n != nil {
			n.Observers = append(n.Observers, o)
		}
	}
	if err := obs.Err(); err != nil {
		return nil, err
	}
	for _, n := range ov.Nodes {
		n.place()
	}
	return ov, nil
}

func (n *LoraNode) place() {
	sort.Slice(n.Observers, func(i, j int) bool { return n.Observers[i].LastHeard > n.Observers[j].LastHeard })
	if n.Protocol == LoraMeshtastic && n.NodeLat != nil && n.NodeLon != nil {
		n.Placement, n.Lat, n.Lon = "reported", n.NodeLat, n.NodeLon
		return
	}
	if len(n.Observers) == 0 {
		return
	}
	samples := make([]geo.Sample, len(n.Observers))
	for i, o := range n.Observers {
		samples[i] = geo.Sample{Lat: o.Lat, Lon: o.Lon, RSSI: o.BestRSSI}
	}
	est := geo.EstimateCentroid(samples)
	n.Placement, n.Lat, n.Lon, n.RadiusMeters = "estimated", &est.Lat, &est.Lon, est.RadiusMeters
}
