package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/analysis"
	"github.com/netsurf916/RFScoutWeb/internal/live"
)

// migrateAnalysis adds the analysis bookkeeping columns to pcap_imports.
func migrateAnalysis(db *sql.DB) error {
	for _, c := range [][2]string{
		{"analyzer_version", "INTEGER"},
		{"analyzed_at", "INTEGER"},
		{"analysis_error", "TEXT"},
		{"stats", "TEXT"},
		{"track", "TEXT"},
	} {
		if err := ensureColumn(db, "pcap_imports", c[0], c[1]); err != nil {
			return err
		}
	}
	return nil
}

// captureSeqRange is the records.seq range a capture's derived sightings
// occupy: the base is the first 63 bits of the capture's SHA-256 (the
// scheme the original beacon-only importer used), so a reanalysis can find
// and replace exactly that capture's rows, including ones written by older
// server versions.
func captureSeqRange(hash string) (lo, hi int64, err error) {
	b, err := hex.DecodeString(hash)
	if err != nil || len(b) < 8 {
		return 0, 0, fmt.Errorf("bad capture hash %q", hash)
	}
	lo = int64(binary.BigEndian.Uint64(b[:8]) >> 1)
	hi = lo + 1<<31
	if hi < lo {
		hi = math.MaxInt64
	}
	return lo, hi, nil
}

// MarkAllCapturesStale makes every archived capture eligible for analysis.
func (s *Store) MarkAllCapturesStale() error {
	_, err := s.db.Exec(`UPDATE pcap_imports SET analyzer_version = NULL`)
	return err
}

// MarkCaptureStale queues one capture for (re)analysis.
func (s *Store) MarkCaptureStale(hash string) error {
	_, err := s.db.Exec(`UPDATE pcap_imports SET analyzer_version = NULL WHERE hash = ?`, hash)
	return err
}

func (s *Store) nextStaleCapture() (hash, deviceID string, ok bool, err error) {
	err = s.db.QueryRow(`SELECT hash, device_id FROM pcap_imports
		WHERE analyzer_version IS NULL OR analyzer_version <> ?
		ORDER BY uploaded_at, hash LIMIT 1`, analysis.Version).Scan(&hash, &deviceID)
	if err == sql.ErrNoRows {
		return "", "", false, nil
	}
	return hash, deviceID, err == nil, err
}

func (s *Store) markAnalysisFailed(hash string, cause error) error {
	_, err := s.db.Exec(`UPDATE pcap_imports SET analyzer_version = ?, analyzed_at = ?, analysis_error = ? WHERE hash = ?`,
		analysis.Version, time.Now().Unix(), cause.Error(), hash)
	return err
}

func jsonText(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return string(b)
}

func unixOrNil(t time.Time, relative bool) any {
	if relative || t.IsZero() {
		return nil
	}
	return t.Unix()
}

func nullF(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func addrTypeLabel(k analysis.Key) string {
	if k.AddrType == analysis.AddrRandom {
		return "random"
	}
	return "public_or_wifi"
}

func sourcesLabel(src uint8) string {
	switch {
	case src&analysis.SourceWiFi != 0 && src&analysis.SourceBLE != 0:
		return "both"
	case src&analysis.SourceBLE != 0:
		return "ble"
	case src&analysis.SourceWiFi != 0:
		return "wifi"
	}
	return "unknown"
}

// deviceDetails is the JSON kept per capture device. device_summary merges
// these across captures.
type deviceDetails struct {
	Channels     []int             `json:"channels,omitempty"`
	APChannel    int               `json:"ap_channel,omitempty"`
	Hidden       bool              `json:"hidden_ssid,omitempty"`
	RevealedSSID string            `json:"revealed_ssid,omitempty"`
	Country      string            `json:"country,omitempty"`
	WPS          map[string]string `json:"wps,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Associations map[string]int    `json:"associations,omitempty"`
	ProbeSSIDs   map[string]int    `json:"probe_ssids,omitempty"`
	Fingerprints map[string]int    `json:"fingerprints,omitempty"`
	DataFrames   int               `json:"data_frames,omitempty"`
	EAPOL        int               `json:"eapol_frames,omitempty"`
	Names        map[string]int    `json:"names,omitempty"`
	CompanyIDs   []string          `json:"company_ids,omitempty"`
	ServiceUUIDs []string          `json:"service_uuids,omitempty"`
	UUID128s     []string          `json:"uuid128s,omitempty"`
	Tags         []string          `json:"tags,omitempty"`
	TxPower      *int              `json:"tx_power,omitempty"`
	RandomKind   string            `json:"random_kind,omitempty"`
	Facts        []int             `json:"facts,omitempty"`
	Sources      []string          `json:"evidence_sources,omitempty"`
	ClassifiedAt *int64            `json:"classified_at,omitempty"`
	ProbeResp    []string          `json:"probe_response_ssids,omitempty"`
}

func buildDetails(d *analysis.Device, relative bool) deviceDetails {
	dd := deviceDetails{
		APChannel: d.APChannel, Hidden: d.HiddenSSID, RevealedSSID: d.RevealedSSID, Country: d.Country,
		WPS: d.WPS, ProbeSSIDs: d.ProbeSSIDs, Fingerprints: d.Fingerprints, DataFrames: d.DataFrames,
		EAPOL: d.EAPOL, Names: d.Names, TxPower: d.TxPower, RandomKind: d.RandomKind,
		Facts: d.Case.Facts, Sources: d.Case.Sources,
	}
	for ch := 1; ch <= 14; ch++ {
		if d.ChannelMask&(1<<(ch-1)) != 0 {
			dd.Channels = append(dd.Channels, ch)
		}
	}
	for c := range d.Capabilities {
		dd.Capabilities = append(dd.Capabilities, c)
	}
	sort.Strings(dd.Capabilities)
	if len(d.Associations) > 0 {
		dd.Associations = map[string]int{}
		for m, n := range d.Associations {
			dd.Associations[m.String()] = n
		}
	}
	for c := range d.CompanyIDs {
		dd.CompanyIDs = append(dd.CompanyIDs, fmt.Sprintf("%04X", c))
	}
	sort.Strings(dd.CompanyIDs)
	for u := range d.ServiceUUIDs {
		dd.ServiceUUIDs = append(dd.ServiceUUIDs, fmt.Sprintf("%04X", u))
	}
	sort.Strings(dd.ServiceUUIDs)
	for u := range d.UUID128s {
		dd.UUID128s = append(dd.UUID128s, u)
	}
	sort.Strings(dd.UUID128s)
	for t := range d.Tags {
		dd.Tags = append(dd.Tags, t)
	}
	sort.Strings(dd.Tags)
	for s := range d.ProbeRespSSIDs {
		dd.ProbeResp = append(dd.ProbeResp, s)
	}
	sort.Strings(dd.ProbeResp)
	if !d.ClassifiedAt.IsZero() && !relative {
		t := d.ClassifiedAt.Unix()
		dd.ClassifiedAt = &t
	}
	return dd
}

func topName(names map[string]int) string {
	best, n := "", 0
	for k, c := range names {
		if c > n || c == n && k < best {
			best, n = k, c
		}
	}
	return best
}

type deviceKey struct {
	mac      string
	addrType int
}

// saveChunk bounds how many rows one write transaction of SaveAnalysis
// stores, and with it how long an upload waits for the writer meanwhile.
const saveChunk = 2000

// SaveAnalysis replaces every row derived from one capture with res, then
// refreshes the position estimates and device summaries it touched.
//
// It is deliberately not one transaction. A large capture carries more than
// a hundred thousand rows, and devices uploading at the same time give up
// after 15 seconds without an answer, so the rows go in as a series of
// short transactions with every lookup done on the read pool in between.
// The capture is marked analyzed only by the last of them: if the server
// stops part-way, the capture is still stale, and the next run starts by
// deleting whatever this one stored. Until then the map may show part of
// the capture's rows.
//
// progress, when set, is told about the slow later stages; the returned
// changes list devices that became classified or started travelling with
// a receiver because of this capture.
func (s *Store) SaveAnalysis(hash, deviceID string, res *analysis.Result, progress func(stage string, done, total int)) ([]SummaryChange, error) {
	if progress == nil {
		progress = func(string, int, int) {}
	}
	lo, hi, err := captureSeqRange(hash)
	if err != nil {
		return nil, err
	}
	progress("storing", 0, 1)
	relative := res.Stats.Relative
	touchedBSSIDs := map[string]bool{}
	touchedDevices := map[deviceKey]bool{}

	// Remember what the old rows covered, so estimates and summaries
	// that lose all their data get cleaned up too.
	rows, err := s.rd.Query(`SELECT DISTINCT bssid FROM records WHERE type = 'wardrive_sighting' AND seq BETWEEN ? AND ?`, lo, hi)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b sql.NullString
		if err := rows.Scan(&b); err != nil {
			rows.Close()
			return nil, err
		}
		if b.Valid {
			touchedBSSIDs[b.String] = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	rows, err = s.rd.Query(`SELECT mac, addr_type FROM capture_devices WHERE capture = ?`, hash)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k deviceKey
		if err := rows.Scan(&k.mac, &k.addrType); err != nil {
			rows.Close()
			return nil, err
		}
		touchedDevices[k] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	err = s.withTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM records WHERE type = 'wardrive_sighting' AND seq BETWEEN ? AND ?`, lo, hi); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM capture_devices WHERE capture = ?`,
			`DELETE FROM capture_events WHERE capture = ?`,
			`DELETE FROM remote_id_reports WHERE capture = ?`,
		} {
			if _, err := tx.Exec(q, hash); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Position samples become ordinary records, so the existing
	// estimator, associations view and map keep working unchanged.
	now := time.Now().Unix()
	for start := 0; start < len(res.Samples); start += saveChunk {
		end := min(start+saveChunk, len(res.Samples))
		err := s.withTx(func(tx *sql.Tx) error {
			ins, err := tx.Prepare(`INSERT INTO records (device_id, seq, received_at, type, utc, lat, lon, bssid, associated_bssid, ssid, rssi, classification, raw)
				VALUES (?, ?, ?, 'wardrive_sighting', ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(device_id, seq) DO NOTHING`)
			if err != nil {
				return err
			}
			defer ins.Close()
			for i := start; i < end; i++ {
				smp := res.Samples[i]
				d := res.Devices[smp.Key]
				if d == nil {
					continue
				}
				mac := smp.MAC.String()
				var assoc any
				if smp.Assoc != nil {
					assoc = smp.Assoc.String()
				}
				ssid := d.SSID
				if ssid == "" {
					ssid = d.RevealedSSID
				}
				raw := fmt.Sprintf(`{"source":"pcap_import","capture":%q,"address_type":%q,"radio":%q,"kind":%q,"packets":%d}`,
					hash, addrTypeLabel(smp.Key), sourcesLabel(d.Sources), analysis.DeviceKind(d), smp.Packets)
				var rssi any
				if smp.RSSI != nil {
					rssi = *smp.RSSI
				}
				if _, err := ins.Exec(deviceID, lo+int64(i), now, unixOrNil(smp.Time, relative), smp.Lat, smp.Lon,
					mac, assoc, nullableString(ssid), rssi, nullableString(d.Case.Classification(analysis.ThresholdPossible)), raw); err != nil {
					return fmt.Errorf("insert sample: %w", err)
				}
				touchedBSSIDs[mac] = true
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	devices := make([]*analysis.Device, 0, len(res.Devices))
	for _, d := range res.Devices {
		devices = append(devices, d)
	}
	for start := 0; start < len(devices); start += saveChunk {
		end := min(start+saveChunk, len(devices))
		err := s.withTx(func(tx *sql.Tx) error {
			dev, err := tx.Prepare(`INSERT INTO capture_devices (capture, mac, addr_type, sources, kind, vendor, randomized,
				first_seen, last_seen, packets, best_rssi, ssid, auth, name, class, brand, score, associated_bssid, details)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
			if err != nil {
				return err
			}
			defer dev.Close()
			for _, d := range devices[start:end] {
				var assoc any
				if a := analysis.TopAssociation(d); a != nil {
					assoc = a.String()
				}
				ssid := d.SSID
				if ssid == "" {
					ssid = d.RevealedSSID
				}
				var rssi any
				if d.BestRSSI != nil {
					rssi = *d.BestRSSI
				}
				class := d.Case.Classification(analysis.ThresholdPossible)
				brand := ""
				if d.Case.Score > 0 {
					brand = d.Case.Brand
				}
				if _, err := dev.Exec(hash, d.MAC.String(), int(d.AddrType), int(d.Sources), analysis.DeviceKind(d),
					nullableString(d.Vendor), boolInt(d.Randomized), unixOrNil(d.FirstSeen, relative), unixOrNil(d.LastSeen, relative),
					d.Packets, rssi, nullableString(ssid), nullableString(d.Auth), nullableString(topName(d.Names)),
					nullableString(class), nullableString(brand), d.Case.Score, assoc, jsonText(buildDetails(d, relative))); err != nil {
					return fmt.Errorf("insert capture device: %w", err)
				}
				touchedDevices[deviceKey{d.MAC.String(), int(d.AddrType)}] = true
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	// Last, and the only step that marks the capture analyzed.
	err = s.withTx(func(tx *sql.Tx) error {
		ev, err := tx.Prepare(`INSERT INTO capture_events (capture, type, severity, utc, lat, lon, mac, peer, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer ev.Close()
		for _, e := range res.Events {
			var lat, lon any
			if e.HasPos {
				lat, lon = e.Lat, e.Lon
			}
			if _, err := ev.Exec(hash, e.Type, e.Severity, unixOrNil(e.Time, relative), lat, lon,
				nullableString(e.MAC), nullableString(e.Peer), jsonText(e.Details)); err != nil {
				return err
			}
		}

		rid, err := tx.Prepare(`INSERT INTO remote_id_reports (capture, mac, utc, rx_lat, rx_lon, rssi, transport, lat, lon,
			alt_m, height_m, speed_ms, direction, status, operator_lat, operator_lon, uas_id, id_type, ua_type, operator_id, self_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer rid.Close()
		for _, r := range res.RemoteID {
			l := r.Location
			var rxLat, rxLon, rssi, dir, opLat, opLon any
			if r.RxHasPos {
				rxLat, rxLon = r.RxLat, r.RxLon
			}
			if r.RSSI != nil {
				rssi = *r.RSSI
			}
			if l.DirectionDeg != nil {
				dir = *l.DirectionDeg
			}
			if r.System != nil {
				opLat, opLon = nullF(r.System.OperatorLat), nullF(r.System.OperatorLon)
			}
			var uas, idType, uaType string
			if r.BasicID != nil {
				uas, idType, uaType = r.BasicID.UASID, r.BasicID.IDType, r.BasicID.UAType
			}
			if _, err := rid.Exec(hash, r.MAC, unixOrNil(r.Time, relative), rxLat, rxLon, rssi, r.Transport, *l.Lat, *l.Lon,
				nullF(l.AltGeoM), nullF(l.HeightM), nullF(l.SpeedMS), dir, nullableString(l.Status), opLat, opLon,
				nullableString(uas), nullableString(idType), nullableString(uaType), nullableString(r.OperatorID),
				nullableString(r.SelfID)); err != nil {
				return err
			}
		}

		track := res.Track
		if len(track) > 5000 { // keep the map light: thin very long drives
			step := float64(len(track)) / 5000
			thin := make([]analysis.TrackPoint, 0, 5001)
			for f := 0.0; int(f) < len(track); f += step {
				thin = append(thin, track[int(f)])
			}
			thin = append(thin, track[len(track)-1])
			track = thin
		}
		pts := make([][3]float64, len(track))
		for i, p := range track {
			t := float64(0)
			if !relative {
				t = float64(p.Time.Unix())
			}
			pts[i] = [3]float64{math.Round(p.Lat*1e6) / 1e6, math.Round(p.Lon*1e6) / 1e6, t}
		}
		_, err = tx.Exec(`UPDATE pcap_imports SET analyzer_version = ?, analyzed_at = ?, analysis_error = NULL, stats = ?, track = ? WHERE hash = ?`,
			analysis.Version, time.Now().Unix(), jsonText(res.Stats), jsonText(pts), hash)
		return err
	})
	if err != nil {
		return nil, err
	}

	done := 0
	for b := range touchedBSSIDs {
		if err := s.RecomputeEstimateForBSSID(b); err != nil {
			return nil, fmt.Errorf("recompute estimate for %q: %w", b, err)
		}
		done++
		if done%250 == 0 {
			progress("estimating positions", done, len(touchedBSSIDs))
		}
	}
	keys := make([]deviceKey, 0, len(touchedDevices))
	for k := range touchedDevices {
		keys = append(keys, k)
	}
	return s.rebuildSummaries(keys, progress)
}

// SummaryChange is a device whose merged summary newly crossed into
// "classified" or "travelling with a receiver".
type SummaryChange struct {
	MAC             string `json:"mac"`
	AddrType        int    `json:"addr_type"`
	Kind            string `json:"kind"`
	Class           string `json:"class,omitempty"`
	Brand           string `json:"brand,omitempty"`
	Score           int    `json:"score"`
	Vendor          string `json:"vendor,omitempty"`
	Name            string `json:"name,omitempty"`
	NewlyClassified bool   `json:"newly_classified,omitempty"`
	NewlyFollowing  bool   `json:"newly_following,omitempty"`
	FollowReason    string `json:"follow_reason,omitempty"`
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// summaryDetails is device_summary.details.
type summaryDetails struct {
	deviceDetails
	Names       map[string]int `json:"names,omitempty"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	Follow      *FollowInfo    `json:"follow,omitempty"`
	CaptureList []string       `json:"capture_hashes,omitempty"`
}

func mergeCounts(dst *map[string]int, src map[string]int) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = map[string]int{}
	}
	for k, v := range src {
		(*dst)[k] += v
	}
}

func mergeSet(dst []string, src []string) []string {
	seen := map[string]bool{}
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range src {
		if !seen[v] {
			dst = append(dst, v)
			seen[v] = true
		}
	}
	sort.Strings(dst)
	return dst
}

func mergeInts(dst, src []int) []int {
	seen := map[int]bool{}
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range src {
		if !seen[v] {
			dst = append(dst, v)
			seen[v] = true
		}
	}
	sort.Ints(dst)
	return dst
}

// summaryUpdate is one device's rebuilt summary, ready to be written.
type summaryUpdate struct {
	key    deviceKey
	args   []any // the device_summary row; nil when the device has no capture rows left
	change *SummaryChange
}

const summaryUpsert = `INSERT INTO device_summary (mac, addr_type, sources, kind, vendor, randomized, first_seen, last_seen,
	captures, packets, best_rssi, ssid, auth, class, brand, score, following, details, updated_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(mac, addr_type) DO UPDATE SET sources = excluded.sources, kind = excluded.kind, vendor = excluded.vendor,
	randomized = excluded.randomized, first_seen = excluded.first_seen, last_seen = excluded.last_seen,
	captures = excluded.captures, packets = excluded.packets, best_rssi = excluded.best_rssi, ssid = excluded.ssid,
	auth = excluded.auth, class = excluded.class, brand = excluded.brand, score = excluded.score,
	following = excluded.following, details = excluded.details, updated_at = excluded.updated_at`

// rebuildSummaries merges each device's capture rows into its summary. The
// merge reads the device's whole sighting history, which is slow on a
// large database, so it runs on the read pool; the writer is held only to
// store each batch of finished rows.
func (s *Store) rebuildSummaries(keys []deviceKey, progress func(stage string, done, total int)) ([]SummaryChange, error) {
	db, err := analysis.Facts()
	if err != nil {
		return nil, err
	}
	if progress == nil {
		progress = func(string, int, int) {}
	}
	var changes []SummaryChange
	const batch = 200
	for start := 0; start < len(keys); start += batch {
		end := min(start+batch, len(keys))
		updates := make([]summaryUpdate, 0, end-start)
		for _, k := range keys[start:end] {
			u, err := s.summaryFor(s.rd, db, k)
			if err != nil {
				return nil, err
			}
			updates = append(updates, u)
		}
		err := s.withTx(func(tx *sql.Tx) error {
			for _, u := range updates {
				var err error
				if u.args == nil {
					_, err = tx.Exec(`DELETE FROM device_summary WHERE mac = ? AND addr_type = ?`, u.key.mac, u.key.addrType)
				} else {
					_, err = tx.Exec(summaryUpsert, u.args...)
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		for _, u := range updates {
			if u.change != nil {
				changes = append(changes, *u.change)
			}
		}
		progress("summarizing devices", end, len(keys))
	}
	return changes, nil
}

// summaryFor reads everything known about one device through q and returns
// the summary row to store for it. It writes nothing.
func (s *Store) summaryFor(q queryer, db *analysis.Database, k deviceKey) (summaryUpdate, error) {
	u := summaryUpdate{key: k}
	var prevClass string
	var prevFollowing int
	if err := q.QueryRow(`SELECT COALESCE(class,''), following FROM device_summary WHERE mac = ? AND addr_type = ?`,
		k.mac, k.addrType).Scan(&prevClass, &prevFollowing); err != nil && err != sql.ErrNoRows {
		return u, err
	}
	rows, err := q.Query(`SELECT capture, sources, kind, vendor, randomized, first_seen, last_seen, packets, best_rssi,
		ssid, auth, details FROM capture_devices WHERE mac = ? AND addr_type = ?`, k.mac, k.addrType)
	if err != nil {
		return u, err
	}
	var (
		n                  int
		sources, packets   int
		kind               string
		vendor, ssid, auth sql.NullString
		randomized         int
		first, last        sql.NullInt64
		best               sql.NullInt64
		det                summaryDetails
	)
	for rows.Next() {
		var capture, k2, dj string
		var src, rnd, pk int
		var v, ss, au sql.NullString
		var f, l, b sql.NullInt64
		var djn sql.NullString
		if err := rows.Scan(&capture, &src, &k2, &v, &rnd, &f, &l, &pk, &b, &ss, &au, &djn); err != nil {
			rows.Close()
			return u, err
		}
		dj = djn.String
		n++
		sources |= src
		packets += pk
		randomized = rnd
		if kind == "" || k2 == "ap" {
			kind = k2
		}
		if v.Valid {
			vendor = v
		}
		if ss.Valid {
			ssid = ss
		}
		if au.Valid && (au.String != analysis.AuthUnknown || !auth.Valid) {
			auth = au
		}
		if f.Valid && (!first.Valid || f.Int64 < first.Int64) {
			first = f
		}
		if l.Valid && (!last.Valid || l.Int64 > last.Int64) {
			last = l
		}
		if b.Valid && (!best.Valid || b.Int64 > best.Int64) {
			best = b
		}
		var cd deviceDetails
		if dj != "" {
			_ = json.Unmarshal([]byte(dj), &cd)
		}
		det.CaptureList = append(det.CaptureList, capture)
		det.Channels = mergeInts(det.Channels, cd.Channels)
		if cd.APChannel != 0 {
			det.APChannel = cd.APChannel
		}
		det.Hidden = det.Hidden || cd.Hidden
		if cd.RevealedSSID != "" {
			det.RevealedSSID = cd.RevealedSSID
		}
		if cd.Country != "" {
			det.Country = cd.Country
		}
		if cd.WPS != nil {
			if det.WPS == nil {
				det.WPS = map[string]string{}
			}
			for a, b := range cd.WPS {
				det.WPS[a] = b
			}
		}
		det.Capabilities = mergeSet(det.Capabilities, cd.Capabilities)
		mergeCounts(&det.Associations, cd.Associations)
		mergeCounts(&det.ProbeSSIDs, cd.ProbeSSIDs)
		mergeCounts(&det.Fingerprints, cd.Fingerprints)
		mergeCounts(&det.Names, cd.Names)
		det.DataFrames += cd.DataFrames
		det.EAPOL += cd.EAPOL
		det.CompanyIDs = mergeSet(det.CompanyIDs, cd.CompanyIDs)
		det.ServiceUUIDs = mergeSet(det.ServiceUUIDs, cd.ServiceUUIDs)
		det.UUID128s = mergeSet(det.UUID128s, cd.UUID128s)
		det.Tags = mergeSet(det.Tags, cd.Tags)
		det.ProbeResp = mergeSet(det.ProbeResp, cd.ProbeResp)
		if cd.TxPower != nil {
			det.TxPower = cd.TxPower
		}
		if cd.RandomKind != "" {
			det.RandomKind = cd.RandomKind
		}
		det.Facts = mergeInts(det.Facts, cd.Facts)
		if cd.ClassifiedAt != nil && (det.ClassifiedAt == nil || *cd.ClassifiedAt < *det.ClassifiedAt) {
			det.ClassifiedAt = cd.ClassifiedAt
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return u, err
	}
	rows.Close()
	if n == 0 {
		return u, nil // no capture rows left: the summary is deleted
	}
	// Evidence accumulated across every capture is scored as one case.
	facts := map[int]bool{}
	for _, f := range det.Facts {
		facts[f] = true
	}
	cr := db.Evaluate(facts)
	det.Sources = cr.Sources
	det.Fingerprint = topKey(det.Fingerprints)
	det.deviceDetails.Names = nil

	follow, err := s.followAnalysis(q, k.mac)
	if err != nil {
		return u, err
	}
	det.Follow = follow
	following := 0
	if follow != nil && follow.Following && kind != "ap" {
		following = 1
	}
	brand := ""
	if cr.Score > 0 {
		brand = cr.Brand
	}
	u.args = []any{k.mac, k.addrType, sources, kind, vendor, randomized, first, last, n, packets, best, ssid, auth,
		nullableString(cr.Classification(analysis.ThresholdPossible)), nullableString(brand), cr.Score, following,
		jsonText(det), time.Now().Unix()}
	newClass := cr.Classification(analysis.ThresholdPossible)
	ch := &SummaryChange{MAC: k.mac, AddrType: k.addrType, Kind: kind, Class: newClass, Brand: brand, Score: cr.Score,
		Vendor: vendor.String, Name: topKey(det.Names)}
	ch.NewlyClassified = newClass != "" && newClass != prevClass
	if following == 1 && prevFollowing == 0 {
		ch.NewlyFollowing = true
		ch.FollowReason = follow.Reason
	}
	if ch.NewlyClassified || ch.NewlyFollowing {
		u.change = ch
	}
	return u, nil
}

func topKey(m map[string]int) string {
	best, n := "", 0
	for k, c := range m {
		if c > n || c == n && k < best {
			best, n = k, c
		}
	}
	return best
}

// FollowInfo is the time-aware "is this travelling with the receiver"
// analysis of one address's sightings. A fixed transmitter can be heard
// over a few hundred meters of road; one heard continuously while the
// receiver covers kilometers, or at several far-apart places on separate
// occasions, is moving with it.
type FollowInfo struct {
	Following      bool    `json:"following"`
	Reason         string  `json:"reason,omitempty"`
	Sessions       int     `json:"sessions"`
	Places         int     `json:"places"`
	MaxSessionKm   float64 `json:"max_session_km"`
	MaxSessionMin  float64 `json:"max_session_min"`
	TotalSpanHours float64 `json:"total_span_hours"`
	TimedSightings int     `json:"timed_sightings"`
}

const (
	followSessionGap  = 10 * time.Minute
	followMinDuration = 5 * time.Minute
	followMinKm       = 1.5
	followPlaceKm     = 2.0
	followMinPlaces   = 3
)

func (s *Store) followAnalysis(q queryer, mac string) (*FollowInfo, error) {
	rows, err := q.Query(`SELECT utc, lat, lon FROM records WHERE bssid = ? AND utc IS NOT NULL AND lat IS NOT NULL AND lon IS NOT NULL ORDER BY utc`, mac)
	if err != nil {
		return nil, err
	}
	type pt struct {
		t        int64
		lat, lon float64
	}
	var pts []pt
	for rows.Next() {
		var p pt
		if err := rows.Scan(&p.t, &p.lat, &p.lon); err != nil {
			rows.Close()
			return nil, err
		}
		pts = append(pts, p)
	}
	rows.Close()
	if len(pts) < 2 {
		return nil, nil
	}
	fi := &FollowInfo{TimedSightings: len(pts), TotalSpanHours: math.Round(float64(pts[len(pts)-1].t-pts[0].t)/36) / 100}
	var places [][2]float64
	addPlace := func(lat, lon float64) {
		for _, p := range places {
			if analysis.Haversine(p[0], p[1], lat, lon) < followPlaceKm*1000 {
				return
			}
		}
		places = append(places, [2]float64{lat, lon})
	}
	i := 0
	for i < len(pts) {
		j := i
		for j+1 < len(pts) && time.Duration(pts[j+1].t-pts[j].t)*time.Second <= followSessionGap {
			j++
		}
		fi.Sessions++
		minLat, maxLat, minLon, maxLon := pts[i].lat, pts[i].lat, pts[i].lon, pts[i].lon
		for k := i; k <= j; k++ {
			minLat, maxLat = math.Min(minLat, pts[k].lat), math.Max(maxLat, pts[k].lat)
			minLon, maxLon = math.Min(minLon, pts[k].lon), math.Max(maxLon, pts[k].lon)
		}
		km := analysis.Haversine(minLat, minLon, maxLat, maxLon) / 1000
		dur := float64(pts[j].t-pts[i].t) / 60
		if km > fi.MaxSessionKm {
			fi.MaxSessionKm = math.Round(km*100) / 100
		}
		if dur > fi.MaxSessionMin {
			fi.MaxSessionMin = math.Round(dur*10) / 10
		}
		if km >= followMinKm && time.Duration(dur*float64(time.Minute)) >= followMinDuration {
			fi.Following = true
			fi.Reason = fmt.Sprintf("heard continuously for %.0f min across %.1f km", dur, km)
		}
		addPlace((minLat+maxLat)/2, (minLon+maxLon)/2)
		i = j + 1
	}
	fi.Places = len(places)
	if !fi.Following && fi.Sessions >= followMinPlaces && fi.Places >= followMinPlaces {
		fi.Following = true
		fi.Reason = fmt.Sprintf("seen at %d places at least %.0f km apart on %d separate occasions", fi.Places, followPlaceKm, fi.Sessions)
	}
	return fi, nil
}

// AnalysisWorker analyzes archived captures in the background, one at a
// time, oldest first, whenever one is new or was analyzed by an older
// analysis.Version.
type AnalysisWorker struct {
	s    *Store
	dir  string
	wake chan struct{}

	// Live, when set, receives analysis_started, analysis_progress,
	// analysis_done, analysis_failed, alert and data_changed events.
	Live *live.Broker
}

func (w *AnalysisWorker) publish(typ string, data any) {
	if w.Live != nil {
		w.Live.Publish(typ, data)
	}
}

// Weights of the stages after parsing, within the share of the job they
// report into.
var stageWeights = map[string][2]float64{
	"storing":              {0, 0.15},
	"estimating positions": {0.15, 0.85},
	"summarizing devices":  {0.85, 1},
}

// progress reports a stage as a fraction of the whole job, scaled into
// [from, to], at most a few times a second.
func (w *AnalysisWorker) progress(hash string, from, to float64) func(stage string, done, total int) {
	var last time.Time
	return func(stage string, done, total int) {
		if w.Live == nil || time.Since(last) < 400*time.Millisecond && done < total {
			return
		}
		last = time.Now()
		wgt, ok := stageWeights[stage]
		if !ok {
			wgt = [2]float64{0, 1}
		}
		f := wgt[0]
		if total > 0 {
			f += (wgt[1] - wgt[0]) * float64(done) / float64(total)
		}
		frac := from + (to-from)*f
		w.publish("analysis_progress", map[string]any{"hash": hash, "stage": stage, "done": done, "total": total,
			"fraction": math.Round(frac*1000) / 1000})
	}
}

// maxAlertsPerCapture bounds the individual alert events one capture
// emits; the analysis_done summary still counts every one.
const maxAlertsPerCapture = 40

func (w *AnalysisWorker) finished(hash string, res *analysis.Result, changes []SummaryChange, took time.Duration, reanalysis bool) {
	if w.Live == nil {
		return
	}
	sent := 0
	for _, c := range changes {
		if sent >= maxAlertsPerCapture {
			break
		}
		typ := "surveillance"
		if c.NewlyFollowing {
			typ = "following"
		}
		w.publish("alert", map[string]any{"type": typ, "capture": hash, "device": c})
		sent++
	}
	for _, e := range res.Events {
		if sent >= maxAlertsPerCapture {
			break
		}
		if reanalysis || e.Type == "surveillance" || e.Severity == "info" {
			continue
		}
		w.publish("alert", map[string]any{"type": e.Type, "capture": hash, "event": e})
		sent++
	}
	newClass, newFollow := 0, 0
	for _, c := range changes {
		if c.NewlyClassified {
			newClass++
		}
		if c.NewlyFollowing {
			newFollow++
		}
	}
	st := res.Stats
	w.publish("analysis_done", map[string]any{"hash": hash, "filename": w.s.captureFilename(hash),
		"seconds": math.Round(took.Seconds()*10) / 10, "packets": st.Packets, "devices": st.Devices, "aps": st.APs,
		"stations": st.Stations, "ble_devices": st.BLEDevices, "classified": st.Classified, "events": st.Events,
		"newly_classified": newClass, "newly_following": newFollow, "distance_km": st.DistanceKm, "reanalysis": reanalysis})
	w.publish("data_changed", map[string]any{"reason": "analysis", "capture": hash})
}

func NewAnalysisWorker(s *Store, archiveDir string) *AnalysisWorker {
	return &AnalysisWorker{s: s, dir: archiveDir, wake: make(chan struct{}, 1)}
}

// Notify asks the worker to look for work now.
func (w *AnalysisWorker) Notify() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Run processes pending captures until ctx ends.
func (w *AnalysisWorker) Run(ctx context.Context) {
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	for {
		if n, err := w.RunPending(); err != nil {
			log.Printf("analysis worker: %v", err)
		} else if n > 0 {
			log.Printf("analysis worker: analyzed %d captures", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case <-tick.C:
		}
	}
}

// RunPending analyzes every stale capture and returns how many it did.
// A capture that cannot be read or parsed is marked with its error rather
// than retried forever.
func (w *AnalysisWorker) RunPending() (int, error) {
	n := 0
	for {
		hash, deviceID, ok, err := w.s.nextStaleCapture()
		if err != nil || !ok {
			return n, err
		}
		// A capture analyzed before is being redone for a new analyzer
		// version: its old events are not news.
		var before sql.NullInt64
		_ = w.s.db.QueryRow(`SELECT analyzed_at FROM pcap_imports WHERE hash = ?`, hash).Scan(&before)
		reanalysis := before.Valid
		start := time.Now()
		w.publish("analysis_started", map[string]any{"hash": hash, "filename": w.s.captureFilename(hash), "device": deviceID})
		res, aerr := w.analyze(hash)
		if aerr != nil {
			log.Printf("analysis of %s failed: %v", hash, aerr)
			w.publish("analysis_failed", map[string]any{"hash": hash, "error": aerr.Error()})
			if err := w.s.markAnalysisFailed(hash, aerr); err != nil {
				return n, err
			}
			n++
			continue
		}
		changes, err := w.s.SaveAnalysis(hash, deviceID, res, w.progress(hash, 0.6, 1))
		if err != nil {
			w.publish("analysis_failed", map[string]any{"hash": hash, "error": err.Error()})
			return n, fmt.Errorf("save analysis of %s: %w", hash, err)
		}
		w.finished(hash, res, changes, time.Since(start), reanalysis)
		log.Printf("analyzed %s: %d packets, %d devices, %d samples, %d events in %s",
			hash[:12], res.Stats.Packets, res.Stats.Devices, res.Stats.Samples, len(res.Events),
			time.Since(start).Round(time.Millisecond))
		n++
	}
}

// analyzeCapture is the analyzer the worker runs; tests replace it.
var analyzeCapture = analysis.AnalyzeWith

// analyze runs the analyzer on one archived capture. A panic in a dissector
// is turned into an ordinary analysis error: captures hold frames from any
// nearby transmitter, and an unrecovered panic in this goroutine would stop
// the server, then stop it again at every restart while the capture is
// still stale.
func (w *AnalysisWorker) analyze(hash string) (res *analysis.Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("analysis of %s panicked: %v\n%s", hash, p, debug.Stack())
			res, err = nil, fmt.Errorf("analyzer panic: %v", p)
		}
	}()
	if strings.ContainsAny(hash, `/\.`) {
		return nil, errors.New("invalid capture hash")
	}
	f, err := os.Open(filepath.Join(w.dir, hash+".pcapng"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	size := int64(1)
	if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
		size = fi.Size()
	}
	cr := &countingReader{r: f}
	report := w.progress(hash, 0, 0.6)
	return analyzeCapture(cr, analysis.Options{Progress: func(packets int) {
		report("parsing", int(cr.n), int(size))
	}})
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (s *Store) captureFilename(hash string) string {
	var fn sql.NullString
	_ = s.db.QueryRow(`SELECT filename FROM pcap_imports WHERE hash = ?`, hash).Scan(&fn)
	return fn.String
}
