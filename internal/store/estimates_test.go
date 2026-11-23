package store

import (
	"testing"

	"github.com/netsurf916/RFScoutWeb/internal/geo"
)

func TestEstimateStoresFootprintAndUncertainty(t *testing.T) {
	s := openTestStore(t)
	if _, _, err := s.EnrollDevice("dev1", tokenA, "n", ""); err != nil {
		t.Fatal(err)
	}
	const ap = "a0:b1:c2:d3:e4:f5"
	// Three sightings along one street, ~18 m apart.
	recs := []Record{
		{Seq: 1, BSSID: ap, Lat: ptr(38.98), Lon: ptr(-94.8302), RSSI: ptr(-78)},
		{Seq: 2, BSSID: ap, Lat: ptr(38.98), Lon: ptr(-94.8300), RSSI: ptr(-72)},
		{Seq: 3, BSSID: ap, Lat: ptr(38.98), Lon: ptr(-94.8298), RSSI: ptr(-76)},
	}
	if _, err := s.InsertRecords("dev1", recs); err != nil {
		t.Fatal(err)
	}
	pts, err := s.BSSIDSummary()
	if err != nil || len(pts) != 1 {
		t.Fatalf("summary: %+v %v", pts, err)
	}
	p := pts[0]
	if p.RadiusMeters > 30 {
		t.Fatalf("radius %.1f m for sightings 35 m apart", p.RadiusMeters)
	}
	if p.UncertaintyMeters <= 0 {
		t.Fatalf("uncertainty not stored: %+v", p)
	}
}

func TestEstimatesRefreshOnVersionChange(t *testing.T) {
	s := openTestStore(t)
	if _, _, err := s.EnrollDevice("dev1", tokenA, "n", ""); err != nil {
		t.Fatal(err)
	}
	const ap = "a0:b1:c2:d3:e4:f5"
	if _, err := s.InsertRecords("dev1", []Record{{Seq: 1, BSSID: ap, Lat: ptr(1.0), Lon: ptr(2.0), RSSI: ptr(-70)}}); err != nil {
		t.Fatal(err)
	}

	// A fresh database has never been fully rebuilt.
	if stale, err := s.EstimatesStale(); err != nil || !stale {
		t.Fatalf("fresh db stale=%v err=%v", stale, err)
	}
	// Simulate a cache written by the old estimator: huge radius, no
	// uncertainty.
	if _, err := s.db.Exec(`UPDATE bssid_estimates SET radius_meters = 150, uncertainty_meters = NULL`); err != nil {
		t.Fatal(err)
	}
	pts, _ := s.BSSIDSummary()
	if pts[0].UncertaintyMeters != 150 {
		t.Fatalf("legacy row should report its radius as uncertainty: %+v", pts[0])
	}

	n, err := s.RecomputeEstimatesIfStale()
	if err != nil || n != 1 {
		t.Fatalf("refresh: n=%d err=%v", n, err)
	}
	pts, _ = s.BSSIDSummary()
	if pts[0].RadiusMeters != 10 || pts[0].Method != geo.MethodWeightedCentroid {
		t.Fatalf("not refreshed: %+v", pts[0])
	}
	if stale, err := s.EstimatesStale(); err != nil || stale {
		t.Fatalf("after refresh stale=%v err=%v", stale, err)
	}
	if n, err := s.RecomputeEstimatesIfStale(); err != nil || n != 0 {
		t.Fatalf("second refresh: n=%d err=%v", n, err)
	}

	if _, err := s.db.Exec(`UPDATE estimator_state SET version = ?`, geo.Version-1); err != nil {
		t.Fatal(err)
	}
	if stale, _ := s.EstimatesStale(); !stale {
		t.Fatal("older version not stale")
	}
}
