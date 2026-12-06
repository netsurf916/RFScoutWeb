package store

import (
	"database/sql"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/analysis"
)

// DeviceInfo is the merged identity attached to a map point.
type DeviceInfo struct {
	AddrType   int
	Kind       string // ap | station | ble ("" when no capture saw it)
	Source     string // wifi | ble | both | unknown
	Vendor     string
	Brand      string
	Score      int
	Class      string
	Auth       string
	Name       string
	Randomized bool
	Following  bool
	Tags       []string
	Captures   int
}

func sourcesFromMask(m int) string {
	return sourcesLabel(uint8(m))
}

// deviceInfoByMAC loads the highest-scoring summary row for every MAC.
func (s *Store) deviceInfoByMAC() (map[string]DeviceInfo, error) {
	rows, err := s.rd.Query(`SELECT mac, addr_type, sources, kind, COALESCE(vendor,''), COALESCE(brand,''), MAX(score),
		COALESCE(class,''), COALESCE(auth,''), randomized, following, COALESCE(details,'{}'), captures
		FROM device_summary GROUP BY mac`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]DeviceInfo{}
	for rows.Next() {
		var mac, details string
		var d DeviceInfo
		var src, rnd, fol int
		if err := rows.Scan(&mac, &d.AddrType, &src, &d.Kind, &d.Vendor, &d.Brand, &d.Score, &d.Class, &d.Auth,
			&rnd, &fol, &details, &d.Captures); err != nil {
			return nil, err
		}
		d.Source, d.Randomized, d.Following = sourcesFromMask(src), rnd == 1, fol == 1
		var det struct {
			Tags  []string       `json:"tags"`
			Names map[string]int `json:"names"`
		}
		_ = json.Unmarshal([]byte(details), &det)
		d.Tags = det.Tags
		d.Name = topKey(det.Names)
		out[mac] = d
	}
	return out, rows.Err()
}

// liveSourcesQuery reads the records that did not come from a capture.
// Its WHERE clause repeats idx_records_live_bssid's word for word: that is
// what lets SQLite answer from that small index instead of visiting every
// capture sighting in the table.
const liveSourcesQuery = `SELECT bssid, COALESCE(MAX(raw LIKE '%"address_type":"random%'), 0), MAX(associated_bssid IS NOT NULL)
	FROM records WHERE type <> 'wardrive_sighting' AND bssid IS NOT NULL GROUP BY bssid`

// liveSources guesses the radio of addresses only known from live device
// records, from the address type the firmware reported.
func (s *Store) liveSources() (map[string]string, error) {
	rows, err := s.rd.Query(liveSourcesQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var b string
		var random, assoc int
		if err := rows.Scan(&b, &random, &assoc); err != nil {
			return nil, err
		}
		switch {
		case random == 1:
			out[b] = "ble"
		case assoc == 1:
			out[b] = "wifi"
		}
	}
	return out, rows.Err()
}

// Fact returns one surveillance fact by ID, for display.
func Fact(id int) *analysis.Fact {
	db, err := analysis.Facts()
	if err != nil || id < 1 || id > len(db.Facts) {
		return nil
	}
	f := db.Facts[id-1]
	return &f
}

// Observation is one stored sighting of an address.
type Observation struct {
	UTC     *int64  `json:"utc,omitempty"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	RSSI    *int    `json:"rssi,omitempty"`
	Type    string  `json:"type"`
	Device  string  `json:"device"`
	Assoc   string  `json:"associated_bssid,omitempty"`
	SSID    string  `json:"ssid,omitempty"`
	Class   string  `json:"classification,omitempty"`
	Capture string  `json:"capture,omitempty"`
	Packets int     `json:"packets,omitempty"`
}

// Peer is an address related to the one being inspected.
type Peer struct {
	MAC      string  `json:"mac"`
	SSID     string  `json:"ssid,omitempty"`
	Vendor   string  `json:"vendor,omitempty"`
	Kind     string  `json:"kind,omitempty"`
	Class    string  `json:"class,omitempty"`
	Count    int     `json:"count"`
	LastSeen *int64  `json:"last_seen,omitempty"`
	Located  bool    `json:"located"`
	Lat      float64 `json:"lat,omitempty"`
	Lon      float64 `json:"lon,omitempty"`
}

// DeviceDetail is everything known about one address.
type DeviceDetail struct {
	MAC          string            `json:"mac"`
	Summaries    []json.RawMessage `json:"summaries"`
	Estimate     *BSSIDPoint       `json:"estimate,omitempty"`
	Facts        []analysis.Fact   `json:"facts,omitempty"`
	Observations []Observation     `json:"observations"`
	ObsTotal     int               `json:"observations_total"`
	APs          []Peer            `json:"access_points,omitempty"` // as a station: APs it talked to
	Stations     []Peer            `json:"stations,omitempty"`      // as an AP: stations that talked to it
	SameSSID     []Peer            `json:"same_ssid,omitempty"`     // other BSSIDs of its network name
	Events       []EventRow        `json:"events,omitempty"`
	Captures     []json.RawMessage `json:"captures,omitempty"`
	RemoteID     []RemoteIDRow     `json:"remote_id,omitempty"`
}

const maxDetailObservations = 4000

// DeviceDetail assembles the click-through view for mac.
func (s *Store) DeviceDetail(mac string) (*DeviceDetail, error) {
	mac = strings.ToLower(mac)
	dd := &DeviceDetail{MAC: mac, Observations: []Observation{}}

	rows, err := s.rd.Query(`SELECT addr_type, sources, kind, vendor, randomized, first_seen, last_seen, captures, packets,
		best_rssi, ssid, auth, class, brand, score, following, details FROM device_summary WHERE mac = ? ORDER BY score DESC`, mac)
	if err != nil {
		return nil, err
	}
	factSet := map[int]bool{}
	var ssid string
	for rows.Next() {
		var addrType, src, rnd, captures, packets, score, fol int
		var kind string
		var vendor, ss, auth, class, brand, details sql.NullString
		var first, last, best sql.NullInt64
		if err := rows.Scan(&addrType, &src, &kind, &vendor, &rnd, &first, &last, &captures, &packets, &best, &ss, &auth,
			&class, &brand, &score, &fol, &details); err != nil {
			rows.Close()
			return nil, err
		}
		var det map[string]any
		_ = json.Unmarshal([]byte(details.String), &det)
		if fs, ok := det["facts"].([]any); ok {
			for _, f := range fs {
				if v, ok := f.(float64); ok {
					factSet[int(v)] = true
				}
			}
		}
		if ss.Valid && ssid == "" {
			ssid = ss.String
		}
		m := map[string]any{
			"addr_type": addrType, "address_type": map[bool]string{true: "random", false: "public_or_wifi"}[addrType == 1],
			"source": sourcesFromMask(src), "kind": kind, "vendor": vendor.String, "randomized": rnd == 1,
			"captures": captures, "packets": packets, "ssid": ss.String, "auth": auth.String,
			"class": class.String, "brand": brand.String, "score": score, "following": fol == 1, "details": det,
		}
		if first.Valid {
			m["first_seen"] = first.Int64
		}
		if last.Valid {
			m["last_seen"] = last.Int64
		}
		if best.Valid {
			m["best_rssi"] = best.Int64
		}
		b, _ := json.Marshal(m)
		dd.Summaries = append(dd.Summaries, b)
	}
	rows.Close()
	ids := make([]int, 0, len(factSet))
	for id := range factSet {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		if f := Fact(id); f != nil {
			dd.Facts = append(dd.Facts, *f)
		}
	}

	if pts, err := s.bssidPoints(`WHERE bssid = ?`, mac); err == nil && len(pts) == 1 {
		dd.Estimate = &pts[0]
	}

	if err := s.rd.QueryRow(`SELECT COUNT(*) FROM records WHERE bssid = ? AND lat IS NOT NULL`, mac).Scan(&dd.ObsTotal); err != nil {
		return nil, err
	}
	rows, err = s.rd.Query(`SELECT r.utc, r.lat, r.lon, r.rssi, COALESCE(r.type,''), r.device_id, COALESCE(d.nickname,''),
		COALESCE(r.associated_bssid,''), COALESCE(r.ssid,''), COALESCE(r.classification,''), COALESCE(r.raw,'')
		FROM records r LEFT JOIN devices d ON d.device_id = r.device_id
		WHERE r.bssid = ? AND r.lat IS NOT NULL AND r.lon IS NOT NULL
		ORDER BY COALESCE(r.utc, r.received_at) DESC LIMIT ?`, mac, maxDetailObservations)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var o Observation
		var utc sql.NullInt64
		var rssi sql.NullInt64
		var devID, nick, raw string
		if err := rows.Scan(&utc, &o.Lat, &o.Lon, &rssi, &o.Type, &devID, &nick, &o.Assoc, &o.SSID, &o.Class, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		if utc.Valid {
			v := utc.Int64
			o.UTC = &v
		}
		if rssi.Valid {
			v := int(rssi.Int64)
			o.RSSI = &v
		}
		o.Device = devID
		if nick != "" {
			o.Device = nick
		}
		if strings.Contains(raw, `"capture"`) {
			var r struct {
				Capture string `json:"capture"`
				Packets int    `json:"packets"`
			}
			if json.Unmarshal([]byte(raw), &r) == nil {
				o.Capture, o.Packets = r.Capture, r.Packets
			}
		}
		dd.Observations = append(dd.Observations, o)
	}
	rows.Close()

	info, err := s.deviceInfoByMAC()
	if err != nil {
		return nil, err
	}
	est, err := s.estimateIndex()
	if err != nil {
		return nil, err
	}
	peer := func(m string, count int, last *int64) Peer {
		p := Peer{MAC: m, Count: count, LastSeen: last}
		if d, ok := info[m]; ok {
			p.Vendor, p.Kind, p.Class = d.Vendor, d.Kind, d.Class
		}
		if e, ok := est[m]; ok {
			p.SSID, p.Located, p.Lat, p.Lon = e.SSID, true, e.CenterLat, e.CenterLon
			if p.Class == "" {
				p.Class = e.Classification
			}
		}
		return p
	}

	// As a station: every AP named as its associated BSSID.
	rows, err = s.rd.Query(`SELECT associated_bssid, COUNT(*), MAX(COALESCE(utc, received_at)) FROM records
		WHERE bssid = ? AND associated_bssid IS NOT NULL GROUP BY associated_bssid ORDER BY COUNT(*) DESC`, mac)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var m string
		var n int
		var last int64
		if err := rows.Scan(&m, &n, &last); err != nil {
			rows.Close()
			return nil, err
		}
		dd.APs = append(dd.APs, peer(m, n, &last))
	}
	rows.Close()
	// As an AP: every station that named it.
	rows, err = s.rd.Query(`SELECT bssid, COUNT(*), MAX(COALESCE(utc, received_at)) FROM records
		WHERE associated_bssid = ? AND bssid IS NOT NULL GROUP BY bssid ORDER BY COUNT(*) DESC LIMIT 500`, mac)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var m string
		var n int
		var last int64
		if err := rows.Scan(&m, &n, &last); err != nil {
			rows.Close()
			return nil, err
		}
		dd.Stations = append(dd.Stations, peer(m, n, &last))
	}
	rows.Close()
	if ssid != "" {
		rows, err = s.rd.Query(`SELECT mac, packets FROM device_summary WHERE kind = 'ap' AND ssid = ? AND mac <> ? ORDER BY packets DESC LIMIT 100`, ssid, mac)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var m string
			var n int
			if err := rows.Scan(&m, &n); err != nil {
				rows.Close()
				return nil, err
			}
			dd.SameSSID = append(dd.SameSSID, peer(m, n, nil))
		}
		rows.Close()
	}

	if dd.Events, err = s.Events(`WHERE e.mac = ? OR e.peer = ?`, mac, mac); err != nil {
		return nil, err
	}
	if dd.RemoteID, err = s.RemoteIDReports(`WHERE mac = ?`, mac); err != nil {
		return nil, err
	}

	rows, err = s.rd.Query(`SELECT c.capture, COALESCE(p.filename,''), COALESCE(p.device_id,''), c.kind, c.first_seen, c.last_seen,
		c.packets, c.best_rssi, COALESCE(c.class,''), c.score
		FROM capture_devices c LEFT JOIN pcap_imports p ON p.hash = c.capture WHERE c.mac = ? ORDER BY c.first_seen`, mac)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var hash, fn, dev, kind, class string
		var first, last, best sql.NullInt64
		var packets, score int
		if err := rows.Scan(&hash, &fn, &dev, &kind, &first, &last, &packets, &best, &class, &score); err != nil {
			rows.Close()
			return nil, err
		}
		m := map[string]any{"capture": hash, "filename": fn, "device": dev, "kind": kind, "packets": packets, "class": class, "score": score}
		if first.Valid {
			m["first_seen"] = first.Int64
		}
		if last.Valid {
			m["last_seen"] = last.Int64
		}
		if best.Valid {
			m["best_rssi"] = best.Int64
		}
		b, _ := json.Marshal(m)
		dd.Captures = append(dd.Captures, b)
	}
	rows.Close()
	return dd, nil
}

func (s *Store) estimateIndex() (map[string]BSSIDPoint, error) {
	pts, err := s.bssidPoints("")
	if err != nil {
		return nil, err
	}
	out := make(map[string]BSSIDPoint, len(pts))
	for _, p := range pts {
		out[p.BSSID] = p
	}
	return out, nil
}

// EventRow is one stored capture event.
type EventRow struct {
	ID       int64           `json:"id"`
	Capture  string          `json:"capture"`
	Filename string          `json:"filename,omitempty"`
	Type     string          `json:"type"`
	Severity string          `json:"severity"`
	UTC      *int64          `json:"utc,omitempty"`
	Lat      *float64        `json:"lat,omitempty"`
	Lon      *float64        `json:"lon,omitempty"`
	MAC      string          `json:"mac,omitempty"`
	Peer     string          `json:"peer,omitempty"`
	Details  json.RawMessage `json:"details,omitempty"`
}

// Events lists capture events matching where (an optional SQL clause on
// alias e), newest first.
func (s *Store) Events(where string, args ...any) ([]EventRow, error) {
	rows, err := s.rd.Query(`SELECT e.id, e.capture, COALESCE(p.filename,''), e.type, e.severity, e.utc, e.lat, e.lon,
		COALESCE(e.mac,''), COALESCE(e.peer,''), COALESCE(e.details,'null')
		FROM capture_events e LEFT JOIN pcap_imports p ON p.hash = e.capture `+where+`
		ORDER BY COALESCE(e.utc, 0) DESC, e.id DESC LIMIT 5000`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventRow
	for rows.Next() {
		var e EventRow
		var utc sql.NullInt64
		var lat, lon sql.NullFloat64
		var det string
		if err := rows.Scan(&e.ID, &e.Capture, &e.Filename, &e.Type, &e.Severity, &utc, &lat, &lon, &e.MAC, &e.Peer, &det); err != nil {
			return nil, err
		}
		if utc.Valid {
			v := utc.Int64
			e.UTC = &v
		}
		if lat.Valid && lon.Valid {
			a, b := lat.Float64, lon.Float64
			e.Lat, e.Lon = &a, &b
		}
		e.Details = json.RawMessage(det)
		out = append(out, e)
	}
	return out, rows.Err()
}

// RemoteIDRow is one stored Open Drone ID location report.
type RemoteIDRow struct {
	MAC         string   `json:"mac"`
	Capture     string   `json:"capture"`
	UTC         *int64   `json:"utc,omitempty"`
	RxLat       *float64 `json:"rx_lat,omitempty"`
	RxLon       *float64 `json:"rx_lon,omitempty"`
	RSSI        *int     `json:"rssi,omitempty"`
	Transport   string   `json:"transport"`
	Lat         float64  `json:"lat"`
	Lon         float64  `json:"lon"`
	AltM        *float64 `json:"alt_m,omitempty"`
	HeightM     *float64 `json:"height_m,omitempty"`
	SpeedMS     *float64 `json:"speed_ms,omitempty"`
	Direction   *int     `json:"direction,omitempty"`
	Status      string   `json:"status,omitempty"`
	OperatorLat *float64 `json:"operator_lat,omitempty"`
	OperatorLon *float64 `json:"operator_lon,omitempty"`
	UASID       string   `json:"uas_id,omitempty"`
	IDType      string   `json:"id_type,omitempty"`
	UAType      string   `json:"ua_type,omitempty"`
	OperatorID  string   `json:"operator_id,omitempty"`
	SelfID      string   `json:"self_id,omitempty"`
}

func nf(v sql.NullFloat64) *float64 {
	if !v.Valid {
		return nil
	}
	x := v.Float64
	return &x
}

// RemoteIDReports lists drone reports matching where, oldest first.
func (s *Store) RemoteIDReports(where string, args ...any) ([]RemoteIDRow, error) {
	rows, err := s.rd.Query(`SELECT mac, capture, utc, rx_lat, rx_lon, rssi, COALESCE(transport,''), lat, lon, alt_m, height_m,
		speed_ms, direction, COALESCE(status,''), operator_lat, operator_lon, COALESCE(uas_id,''), COALESCE(id_type,''),
		COALESCE(ua_type,''), COALESCE(operator_id,''), COALESCE(self_id,'')
		FROM remote_id_reports `+where+` ORDER BY COALESCE(utc,0), id LIMIT 20000`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RemoteIDRow
	for rows.Next() {
		var r RemoteIDRow
		var utc, rssi, dir sql.NullInt64
		var rxLat, rxLon, alt, h, sp, opLat, opLon sql.NullFloat64
		if err := rows.Scan(&r.MAC, &r.Capture, &utc, &rxLat, &rxLon, &rssi, &r.Transport, &r.Lat, &r.Lon, &alt, &h, &sp, &dir,
			&r.Status, &opLat, &opLon, &r.UASID, &r.IDType, &r.UAType, &r.OperatorID, &r.SelfID); err != nil {
			return nil, err
		}
		if utc.Valid {
			v := utc.Int64
			r.UTC = &v
		}
		if rssi.Valid {
			v := int(rssi.Int64)
			r.RSSI = &v
		}
		if dir.Valid {
			v := int(dir.Int64)
			r.Direction = &v
		}
		r.RxLat, r.RxLon, r.AltM, r.HeightM, r.SpeedMS, r.OperatorLat, r.OperatorLon = nf(rxLat), nf(rxLon), nf(alt), nf(h), nf(sp), nf(opLat), nf(opLon)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CaptureInfo is one archived capture with its analysis outcome.
type CaptureInfo struct {
	Hash            string          `json:"hash"`
	Filename        string          `json:"filename,omitempty"`
	DeviceID        string          `json:"device"`
	SizeBytes       int64           `json:"size_bytes"`
	UploadedAt      int64           `json:"uploaded_at"`
	AnalyzerVersion *int            `json:"analyzer_version,omitempty"`
	AnalyzedAt      *int64          `json:"analyzed_at,omitempty"`
	Error           string          `json:"error,omitempty"`
	Stats           json.RawMessage `json:"stats,omitempty"`
	Track           json.RawMessage `json:"track,omitempty"`
	// TrackFilled counts track points taken from the device's GPS
	// breadcrumbs where the capture itself had no position.
	TrackFilled int `json:"track_filled,omitempty"`
}

// Captures lists archived captures, newest first; withTrack includes each
// one's receiver track.
func (s *Store) Captures(withTrack bool) ([]CaptureInfo, error) {
	trackCol := "NULL"
	if withTrack {
		trackCol = "track"
	}
	rows, err := s.rd.Query(`SELECT hash, COALESCE(filename,''), device_id, size_bytes, uploaded_at, analyzer_version, analyzed_at,
		COALESCE(analysis_error,''), stats, ` + trackCol + ` FROM pcap_imports ORDER BY uploaded_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CaptureInfo
	for rows.Next() {
		var c CaptureInfo
		var ver sql.NullInt64
		var at sql.NullInt64
		var stats, track sql.NullString
		if err := rows.Scan(&c.Hash, &c.Filename, &c.DeviceID, &c.SizeBytes, &c.UploadedAt, &ver, &at, &c.Error, &stats, &track); err != nil {
			return nil, err
		}
		if ver.Valid {
			v := int(ver.Int64)
			c.AnalyzerVersion = &v
		}
		if at.Valid {
			v := at.Int64
			c.AnalyzedAt = &v
		}
		if stats.Valid {
			c.Stats = json.RawMessage(stats.String)
		}
		if track.Valid {
			c.Track = json.RawMessage(track.String)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil || !withTrack {
		return out, err
	}
	for i := range out {
		if err := s.fillTrackFromBreadcrumbs(&out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// trackGapS is the longest stretch without a capture position that is
// left as is; longer ones are filled from breadcrumbs.
const trackGapS = 20

// fillTrackFromBreadcrumbs fills gaps in a capture's track with the
// uploading device's own GPS breadcrumbs from the capture's time span. A
// capture only has positions where its GPS option was written, so a lost
// fix, or a clock the capture could not trust, leaves holes the device's
// breadcrumb log usually covers.
func (s *Store) fillTrackFromBreadcrumbs(c *CaptureInfo) error {
	var st struct {
		Start *time.Time `json:"start"`
		End   *time.Time `json:"end"`
	}
	if len(c.Stats) == 0 || json.Unmarshal(c.Stats, &st) != nil || st.Start == nil || st.End == nil {
		return nil
	}
	var track [][3]float64
	if len(c.Track) > 0 && json.Unmarshal(c.Track, &track) != nil {
		return nil
	}
	rows, err := s.rd.Query(`SELECT utc, lat, lon FROM breadcrumbs WHERE device_id = ? AND utc BETWEEN ? AND ? ORDER BY utc`,
		c.DeviceID, st.Start.Unix(), st.End.Unix())
	if err != nil {
		return err
	}
	var crumbs [][3]float64
	for rows.Next() {
		var utc int64
		var lat, lon float64
		if err := rows.Scan(&utc, &lat, &lon); err != nil {
			rows.Close()
			return err
		}
		crumbs = append(crumbs, [3]float64{lat, lon, float64(utc)})
	}
	rows.Close()
	if len(crumbs) == 0 {
		return nil
	}
	// Times of the capture's own positions; a track without times (a
	// relative clock) cannot be merged by time, so only an empty one is filled.
	var timed [][3]float64
	for _, p := range track {
		if p[2] > 0 {
			timed = append(timed, p)
		}
	}
	if len(track) > 0 && len(timed) == 0 {
		return nil
	}
	covered := func(t float64) bool {
		j := sort.Search(len(timed), func(i int) bool { return timed[i][2] >= t })
		before, after := math.Inf(-1), math.Inf(1)
		if j > 0 {
			before = timed[j-1][2]
		}
		if j < len(timed) {
			after = timed[j][2]
		}
		return t-before < trackGapS || after-t < trackGapS
	}
	merged := append([][3]float64{}, timed...)
	for _, b := range crumbs {
		if !covered(b[2]) {
			merged = append(merged, b)
			c.TrackFilled++
		}
	}
	if c.TrackFilled == 0 {
		return nil
	}
	sort.SliceStable(merged, func(i, j int) bool { return merged[i][2] < merged[j][2] })
	raw, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	c.Track = raw
	return nil
}

// FingerprintGroup is a set of randomized station addresses whose probe
// requests share one radio/driver fingerprint, likely one physical device.
type FingerprintGroup struct {
	Fingerprint string   `json:"fingerprint"`
	MACs        []string `json:"macs"`
	SharedSSIDs []string `json:"shared_probe_ssids,omitempty"`
	Confidence  string   `json:"confidence"` // high: shared probed networks too
	FirstSeen   *int64   `json:"first_seen,omitempty"`
	LastSeen    *int64   `json:"last_seen,omitempty"`
}

// FingerprintGroups clusters randomized stations by probe fingerprint.
// A fingerprint shared by very many addresses is a common device model,
// not one device, unless the addresses also probe for the same networks.
func (s *Store) FingerprintGroups() ([]FingerprintGroup, error) {
	rows, err := s.rd.Query(`SELECT mac, first_seen, last_seen, details FROM device_summary WHERE randomized = 1 AND kind = 'station'`)
	if err != nil {
		return nil, err
	}
	type member struct {
		mac         string
		first, last sql.NullInt64
		probes      map[string]int
	}
	groups := map[string][]member{}
	for rows.Next() {
		var m member
		var det string
		if err := rows.Scan(&m.mac, &m.first, &m.last, &det); err != nil {
			rows.Close()
			return nil, err
		}
		var d struct {
			Fingerprint string         `json:"fingerprint"`
			Probes      map[string]int `json:"probe_ssids"`
		}
		if json.Unmarshal([]byte(det), &d) != nil || d.Fingerprint == "" {
			continue
		}
		m.probes = d.Probes
		groups[d.Fingerprint] = append(groups[d.Fingerprint], m)
	}
	rows.Close()
	var out []FingerprintGroup
	for fp, ms := range groups {
		if len(ms) < 2 {
			continue
		}
		// SSIDs probed by at least two members.
		count := map[string]int{}
		for _, m := range ms {
			for ss := range m.probes {
				count[ss]++
			}
		}
		g := FingerprintGroup{Fingerprint: fp, Confidence: "low"}
		for ss, n := range count {
			if n >= 2 {
				g.SharedSSIDs = append(g.SharedSSIDs, ss)
			}
		}
		sort.Strings(g.SharedSSIDs)
		if len(g.SharedSSIDs) > 0 {
			g.Confidence = "high"
			// Keep only members that probe a shared SSID.
			keep := ms[:0]
			for _, m := range ms {
				for _, ss := range g.SharedSSIDs {
					if m.probes[ss] > 0 {
						keep = append(keep, m)
						break
					}
				}
			}
			ms = keep
		} else if len(ms) > 12 {
			continue // a popular device model, not one device
		}
		for _, m := range ms {
			g.MACs = append(g.MACs, m.mac)
			if m.first.Valid && (g.FirstSeen == nil || m.first.Int64 < *g.FirstSeen) {
				v := m.first.Int64
				g.FirstSeen = &v
			}
			if m.last.Valid && (g.LastSeen == nil || m.last.Int64 > *g.LastSeen) {
				v := m.last.Int64
				g.LastSeen = &v
			}
		}
		sort.Strings(g.MACs)
		if len(g.MACs) >= 2 {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence == "high"
		}
		return len(out[i].MACs) > len(out[j].MACs)
	})
	return out, nil
}

// Follower is a device the following analysis flagged.
type Follower struct {
	MAC      string          `json:"mac"`
	AddrType int             `json:"addr_type"`
	Kind     string          `json:"kind"`
	Vendor   string          `json:"vendor,omitempty"`
	Class    string          `json:"class,omitempty"`
	Brand    string          `json:"brand,omitempty"`
	Score    int             `json:"score"`
	Name     string          `json:"name,omitempty"`
	LastSeen *int64          `json:"last_seen,omitempty"`
	Follow   json.RawMessage `json:"follow"`
	Tags     []string        `json:"tags,omitempty"`
}

// Followers lists every device flagged as travelling with a receiver,
// surveillance-classified and tracker-tagged ones first.
func (s *Store) Followers() ([]Follower, error) {
	rows, err := s.rd.Query(`SELECT mac, addr_type, kind, COALESCE(vendor,''), COALESCE(class,''), COALESCE(brand,''), score, last_seen, details
		FROM device_summary WHERE following = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Follower
	for rows.Next() {
		var f Follower
		var last sql.NullInt64
		var det string
		if err := rows.Scan(&f.MAC, &f.AddrType, &f.Kind, &f.Vendor, &f.Class, &f.Brand, &f.Score, &last, &det); err != nil {
			return nil, err
		}
		if last.Valid {
			v := last.Int64
			f.LastSeen = &v
		}
		var d struct {
			Follow json.RawMessage `json:"follow"`
			Tags   []string        `json:"tags"`
			Names  map[string]int  `json:"names"`
		}
		_ = json.Unmarshal([]byte(det), &d)
		f.Follow, f.Tags, f.Name = d.Follow, d.Tags, topKey(d.Names)
		out = append(out, f)
	}
	rank := func(f Follower) int {
		r := 0
		if f.Class != "" {
			r += 2
		}
		for _, t := range f.Tags {
			if analysis.IsTrackerTag(t) {
				r++
				break
			}
		}
		return r
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank(out[i]) != rank(out[j]) {
			return rank(out[i]) > rank(out[j])
		}
		return out[i].MAC < out[j].MAC
	})
	return out, rows.Err()
}

// MapPoint is a plotted estimate joined with what the analyzer knows
// about the address.
type MapPoint struct {
	BSSIDPoint
	DeviceInfo
	Known bool // a capture has seen this address
}

// MapPoints returns every position estimate with its device information.
func (s *Store) MapPoints() ([]MapPoint, error) {
	pts, err := s.bssidPoints("")
	if err != nil {
		return nil, err
	}
	info, err := s.deviceInfoByMAC()
	if err != nil {
		return nil, err
	}
	live, err := s.liveSources()
	if err != nil {
		return nil, err
	}
	out := make([]MapPoint, 0, len(pts))
	for _, p := range pts {
		mp := MapPoint{BSSIDPoint: p}
		if d, ok := info[p.BSSID]; ok {
			mp.DeviceInfo, mp.Known = d, true
		} else {
			mp.Source = "unknown"
			if src, ok := live[p.BSSID]; ok {
				mp.Source = src
			}
		}
		if mp.BSSIDPoint.Classification == "" {
			mp.BSSIDPoint.Classification = mp.DeviceInfo.Class
		}
		out = append(out, mp)
	}
	return out, nil
}

var _ = time.Now
