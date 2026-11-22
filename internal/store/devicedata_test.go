package store

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// A capture whose GPS dropped out for two minutes gets the device's
// breadcrumbs in that gap, and only there.
func TestCaptureTrackFilledFromBreadcrumbs(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.EnrollDevice("dev1", "aaaaaaaaaaaaaaaaaaaa", "", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	const t0 = 1795300000
	track, _ := json.Marshal([][3]float64{{1, 1, t0}, {1, 1.001, t0 + 10}, {1, 1.01, t0 + 130}, {1, 1.011, t0 + 140}})
	stats := `{"start":"2026-11-21T22:26:40Z","end":"2026-11-21T22:29:00Z"}` // t0 .. t0+140
	if _, err := s.db.Exec(`INSERT INTO pcap_imports (hash, device_id, filename, size_bytes, uploaded_at, stats, track) VALUES ('h', 'dev1', 'f', 1, 1, ?, ?)`, stats, string(track)); err != nil {
		t.Fatal(err)
	}
	var crumbs []Record
	for i, dt := range []int64{5, 60, 90, 120, 135, 600} { // only 60 and 90 fall in the gap
		utc, lat, lon := int64(t0)+dt, 1.0, 1.0+float64(dt)/10000
		crumbs = append(crumbs, Record{Seq: int64(i + 1), UTC: &utc, Lat: &lat, Lon: &lon})
	}
	if n, err := s.InsertBreadcrumbs("dev1", crumbs); err != nil || n != 6 {
		t.Fatalf("insert: %d %v", n, err)
	}
	caps, err := s.Captures(true)
	if err != nil || len(caps) != 1 {
		t.Fatal(caps, err)
	}
	var got [][3]float64
	if err := json.Unmarshal(caps[0].Track, &got); err != nil {
		t.Fatal(err)
	}
	if caps[0].TrackFilled != 2 || len(got) != 6 || got[2][2] != t0+60 || got[3][2] != t0+90 {
		t.Fatalf("filled %d: %v", caps[0].TrackFilled, got)
	}
	if caps, _ := s.Captures(false); caps[0].Track != nil {
		t.Fatal("track sent without being asked for")
	}
}
