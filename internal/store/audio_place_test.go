package store

import (
	"path/filepath"
	"testing"
)

func TestRecordingStartUTC(t *testing.T) {
	for name, want := range map[string]int64{
		"20261122-123459-0600.wav":    1795372499,
		"20261122-123459-0600-01.wav": 1795372499,
		"20261122-235959+0530.wav":    1795372199,
	} {
		got, ok := RecordingStartUTC(name)
		if !ok || got != want {
			t.Errorf("%s: %d %v, want %d", name, got, ok, want)
		}
	}
	if _, ok := RecordingStartUTC("20261122-123459.wav"); ok {
		t.Error("a name without an offset cannot be placed in time")
	}
}

func TestPlaceRecording(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.EnrollDevice("dev1", "aaaaaaaaaaaaaaaaaaaa", "", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	const start = 1795372499
	crumb := func(seq, utc int64, lat float64) Record {
		lon := -94.8
		return Record{Seq: seq, UTC: &utc, Lat: &lat, Lon: &lon}
	}
	if _, err := s.InsertBreadcrumbs("dev1", []Record{crumb(1, start-200, 1), crumb(2, start+10, 2), crumb(3, start+70, 3)}); err != nil {
		t.Fatal(err)
	}
	// A 90 s take: two breadcrumbs during it make a path, placed at the one nearest its start.
	p, got, err := s.PlaceRecording("dev1", "20261122-123459-0600.wav", 90000)
	if err != nil || got != start || p == nil || p.Lat != 2 || p.Approximate || len(p.Path) != 2 {
		t.Fatalf("during: %+v %d %v", p, got, err)
	}
	// Ten minutes later nothing is within 5 minutes; four minutes after the last one is approximate.
	if p, _, _ := s.PlaceRecording("dev1", "20261122-124459-0600.wav", 1000); p != nil {
		t.Fatalf("too far: %+v", p)
	}
	p, _, _ = s.PlaceRecording("dev1", "20261122-124009-0600.wav", 1000) // start+310
	if p == nil || !p.Approximate || p.Lat != 3 || p.GapS != 240 {
		t.Fatalf("nearby: %+v", p)
	}
	if p, _, _ := s.PlaceRecording("dev2", "20261122-123459-0600.wav", 1000); p != nil {
		t.Fatal("another device's breadcrumbs placed it")
	}
}
