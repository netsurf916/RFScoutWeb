package store

import (
	"strings"
	"testing"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/analysis"
)

func approvedDevice(t *testing.T, s *Store, id string) {
	t.Helper()
	if _, _, err := s.EnrollDevice(id, strings.Repeat("t", 32), "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveDevice(id); err != nil {
		t.Fatal(err)
	}
}

func testResult(n int) *analysis.Result {
	m := analysis.MAC{0x00, 0x40, 0x8c, 1, 2, 3}
	k := analysis.Key{MAC: m}
	d := &analysis.Device{Key: k, Sources: analysis.SourceWiFi, IsAP: true, SSID: "Net", Auth: analysis.AuthWPA2PSK,
		FirstSeen: time.Unix(1_700_000_000, 0), LastSeen: time.Unix(1_700_000_100, 0), Packets: n, Facts: map[int]bool{}}
	res := &analysis.Result{Devices: map[analysis.Key]*analysis.Device{k: d}}
	for i := 0; i < n; i++ {
		rssi := -60 - i
		res.Samples = append(res.Samples, analysis.Sample{Key: k, Time: time.Unix(1_700_000_000+int64(i), 0),
			Lat: 38.9 + float64(i)*1e-4, Lon: -94.7, RSSI: &rssi, Packets: 1})
	}
	res.Events = []analysis.Event{{Type: "eapol_handshake", Severity: "info", Time: time.Unix(1_700_000_050, 0), MAC: m.String()}}
	return res
}

func TestSaveAnalysisReplacesCaptureRows(t *testing.T) {
	s := openTestStore(t)
	approvedDevice(t, s, "dev")
	hash := strings.Repeat("ab", 32)
	if err := s.SavePCAPImportMeta(hash, "dev", "drive.pcapng", 100); err != nil {
		t.Fatal(err)
	}
	lo, _, err := captureSeqRange(hash)
	if err != nil {
		t.Fatal(err)
	}
	// A row the old beacon-only importer wrote, and an unrelated live record.
	lat, lon := 38.9, -94.7
	if _, err := s.InsertRecords("dev", []Record{
		{Seq: lo + 5, Type: "wardrive_sighting", BSSID: "aa:aa:aa:aa:aa:aa", Lat: &lat, Lon: &lon},
		{Seq: 1, Type: "surveillance_location", BSSID: "00:40:8c:01:02:03", Lat: &lat, Lon: &lon, Classification: "ALPR"},
	}); err != nil {
		t.Fatal(err)
	}

	for _, n := range []int{5, 3} { // a reanalysis with fewer samples must not leave stale rows
		if _, err := s.SaveAnalysis(hash, "dev", testResult(n), nil); err != nil {
			t.Fatal(err)
		}
		var derived, live, legacy, events int
		s.db.QueryRow(`SELECT COUNT(*) FROM records WHERE type = 'wardrive_sighting'`).Scan(&derived)
		s.db.QueryRow(`SELECT COUNT(*) FROM records WHERE type = 'surveillance_location'`).Scan(&live)
		s.db.QueryRow(`SELECT COUNT(*) FROM records WHERE bssid = 'aa:aa:aa:aa:aa:aa'`).Scan(&legacy)
		s.db.QueryRow(`SELECT COUNT(*) FROM capture_events WHERE capture = ?`, hash).Scan(&events)
		if derived != n || live != 1 || legacy != 0 || events != 1 {
			t.Fatalf("n=%d: derived=%d live=%d legacy=%d events=%d", n, derived, live, legacy, events)
		}
	}

	var version int
	var stats string
	if err := s.db.QueryRow(`SELECT analyzer_version, stats FROM pcap_imports WHERE hash = ?`, hash).Scan(&version, &stats); err != nil {
		t.Fatal(err)
	}
	if version != analysis.Version {
		t.Fatalf("version %d", version)
	}
	if hash2, _, ok, _ := s.nextStaleCapture(); ok {
		t.Fatalf("capture %s still stale", hash2)
	}
	if err := s.MarkAllCapturesStale(); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := s.nextStaleCapture(); !ok {
		t.Fatal("expected a stale capture")
	}

	d, err := s.DeviceDetail("00:40:8C:01:02:03")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Summaries) != 1 || len(d.Observations) != 4 || len(d.Events) != 1 {
		t.Fatalf("detail: %d summaries, %d observations, %d events", len(d.Summaries), len(d.Observations), len(d.Events))
	}
	pts, err := s.MapPoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 1 || pts[0].Kind != "ap" || pts[0].Source != "wifi" || pts[0].Vendor != "" && !strings.Contains(pts[0].Vendor, "Axis") {
		t.Fatalf("points %+v", pts)
	}
}

func TestFollowAnalysis(t *testing.T) {
	s := openTestStore(t)
	approvedDevice(t, s, "dev")
	var recs []Record
	// 20 minutes of sightings while the receiver drives about 3 km north.
	for i := 0; i < 40; i++ {
		utc := int64(1_700_000_000 + i*30)
		lat, lon := 38.9+float64(i)*0.0007, -94.7
		recs = append(recs, Record{Seq: int64(i + 1), Type: "surveillance_location", BSSID: "c1:02:03:04:05:06", UTC: &utc, Lat: &lat, Lon: &lon})
	}
	if _, err := s.InsertRecords("dev", recs); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	fi, err := s.followAnalysis(tx, "c1:02:03:04:05:06")
	if err != nil {
		t.Fatal(err)
	}
	if fi == nil || !fi.Following || fi.Sessions != 1 || fi.MaxSessionKm < 2.5 {
		t.Fatalf("follow %+v", fi)
	}
}
