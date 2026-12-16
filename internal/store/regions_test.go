package store

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// mapFixture stores devices of every type in two regions.
func mapFixture(t *testing.T) *Store {
	t.Helper()
	s := openTestStore(t)
	approvedDevice(t, s, "dev")
	est := func(mac string, lat, lon float64, class string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO bssid_estimates (bssid, center_lat, center_lon, radius_meters, method, observations,
			ssid, classification, last_seen, updated_at) VALUES (?, ?, ?, 10, 'centroid', 3, ?, NULLIF(?,''), 1700000000, 1700000000)`,
			mac, lat, lon, "net-"+mac[:2], class); err != nil {
			t.Fatal(err)
		}
	}
	sum := func(mac string, addrType int, kind, vendor, class string, score, following int, details string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO device_summary (mac, addr_type, sources, kind, vendor, randomized, captures, packets,
			class, score, following, details, updated_at) VALUES (?, ?, 1, ?, ?, 0, 1, 5, ?, ?, ?, ?, 1700000000)`,
			mac, addrType, kind, vendor, class, score, following, details); err != nil {
			t.Fatal(err)
		}
	}
	est("a1:00:00:00:00:01", 38.901, -94.701, "")
	sum("a1:00:00:00:00:01", 0, "ap", "Acme 100%", "", 0, 0, `{"tags":["R\u0026D"],"revealed_ssid":"decoy"}`)
	est("a2:00:00:00:00:02", 38.902, -94.702, "")
	sum("a2:00:00:00:00:02", 0, "station", "Beta", "", 0, 0, `{}`)
	est("a3:00:00:00:00:03", 38.951, -94.701, "") // another region
	sum("a3:00:00:00:00:03", 0, "ble", "Beta", "", 0, 0, `{"names":{"Widget":2}}`)
	est("a4:00:00:00:00:04", 38.951, -94.702, "") // two address types: the higher score describes it
	sum("a4:00:00:00:00:04", 0, "ble", "Beta", "", 0, 0, `{}`)
	sum("a4:00:00:00:00:04", 1, "ble", "Beta", "Tracker", 4, 0, `{}`)
	est("a5:00:00:00:00:05", 38.901, -94.702, "") // travelling
	sum("a5:00:00:00:00:05", 0, "ble", "", "", 0, 1, `{}`)
	est("a6:00:00:00:00:06", 38.901, -94.702, "ALPR") // classified live, in no capture
	est("a7:00:00:00:00:07", 38.901, -94.702, "")     // seen live only
	sum("ff:00:00:00:00:ff", 0, "ap", "Unmapped", "", 0, 0, `{}`)
	lat, lon := 38.901, -94.702
	if _, err := s.db.Exec(`INSERT INTO records (device_id, seq, received_at, type, bssid, lat, lon, raw)
		VALUES ('dev', 1, 1700000000, 'surveillance_location', 'a7:00:00:00:00:07', ?, ?, '{"address_type":"random"}')`, lat, lon); err != nil {
		t.Fatal(err)
	}
	return s
}

func chunkCounts(idx *RegionIndex) map[string]int {
	out := map[string]int{}
	for _, c := range idx.Chunks {
		out[c.String()] = c.Count
	}
	return out
}

func TestRegionsSplitTheMapByPlaceAndType(t *testing.T) {
	s := mapFixture(t)
	idx, err := s.Regions()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"all:evidence": 3, "6445_4264:ap": 1, "6445_4264:station": 1, "6445_4264:other": 1, "6447_4264:ble": 1}
	if got := chunkCounts(idx); !reflect.DeepEqual(got, want) {
		t.Fatalf("chunks %v, want %v", got, want)
	}
	if idx.Total != 7 || idx.MinLat != 38.901 || idx.MaxLat != 38.951 || idx.MinLon != -94.702 || idx.MaxLon != -94.701 {
		t.Fatalf("total %d, bounds %v %v %v %v", idx.Total, idx.MinLat, idx.MinLon, idx.MaxLat, idx.MaxLon)
	}
	if len(idx.Vendors) != 2 || idx.Vendors[0] != (VendorCount{"Beta", 3}) {
		t.Fatalf("vendors %v", idx.Vendors)
	}
}

// The chunks together are exactly the whole map: every device once.
func TestChunksAddUpToTheWholeMap(t *testing.T) {
	s := mapFixture(t)
	idx, err := s.Regions()
	if err != nil {
		t.Fatal(err)
	}
	var chunks []Chunk
	for _, c := range idx.Chunks {
		parsed, err := ParseChunk(c.String())
		if err != nil || parsed != c.Chunk {
			t.Fatalf("ParseChunk(%q) = %v, %v", c.String(), parsed, err)
		}
		chunks = append(chunks, parsed)
	}
	byChunk, err := s.ChunkPoints(chunks)
	if err != nil {
		t.Fatal(err)
	}
	var got []MapPoint
	for _, c := range idx.Chunks {
		if len(byChunk[c.Chunk]) != c.Count {
			t.Errorf("%s: %d points, index says %d", c, len(byChunk[c.Chunk]), c.Count)
		}
		got = append(got, byChunk[c.Chunk]...)
	}
	all, err := s.MapPoints()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range [][]MapPoint{got, all} {
		sort.Slice(l, func(i, j int) bool { return l[i].BSSID < l[j].BSSID })
	}
	if !reflect.DeepEqual(got, all) {
		t.Fatalf("chunks:\n%+v\nwhole map:\n%+v", got, all)
	}
	if all[3].Class != "Tracker" || all[3].Classification != "Tracker" || all[2].Name != "Widget" {
		t.Errorf("summary fields: %+v %+v", all[2], all[3])
	}
	if all[6].Known || all[6].Source != "ble" || all[5].Source != "unknown" {
		t.Errorf("live-only sources: %+v %+v", all[5], all[6])
	}
}

func TestChunkVersionsChangeOnlyWithTheirDevices(t *testing.T) {
	s := mapFixture(t)
	versions := func() map[string]string {
		idx, err := s.Regions()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, c := range idx.Chunks {
			out[c.String()] = c.Version
		}
		return out
	}
	before := versions()
	if !reflect.DeepEqual(before, versions()) {
		t.Fatal("versions are not stable")
	}
	// Moved within its region in the same second as the previous update.
	if _, err := s.db.Exec(`UPDATE bssid_estimates SET center_lat = 38.9015 WHERE bssid = 'a1:00:00:00:00:01'`); err != nil {
		t.Fatal(err)
	}
	// Merged with another capture.
	if _, err := s.db.Exec(`UPDATE device_summary SET captures = 2 WHERE mac = 'a3:00:00:00:00:03'`); err != nil {
		t.Fatal(err)
	}
	var changed []string
	for c, v := range versions() {
		if before[c] != v {
			changed = append(changed, c)
		}
	}
	sort.Strings(changed)
	if want := []string{"6445_4264:ap", "6447_4264:ble"}; !reflect.DeepEqual(changed, want) {
		t.Fatalf("changed %v, want %v", changed, want)
	}
}

func TestSearchPoints(t *testing.T) {
	s := mapFixture(t)
	for _, c := range []struct{ q, vendor, want string }{
		{"A1:00", "", "a1"},
		{"NET-A2", "", "a2"},
		{"widget", "", "a3"},
		{"r&d", "", "a1"}, // escaped inside the stored JSON
		{"decoy", "", ""}, // in details, but nothing the search covers
		{"0%", "", "a1"},  // a literal %, not a wildcard
		{"a_:", "", ""},   // likewise _
		{"tracker", "", "a4"},
		{"", "beta", "a2 a3 a4"},
		{"widget", "beta", "a3"},
		{"unmapped", "", ""},
	} {
		pts, more, err := s.SearchPoints(c.q, c.vendor, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range pts {
			got = append(got, p.BSSID[:2])
		}
		sort.Strings(got)
		if strings.Join(got, " ") != c.want || more {
			t.Errorf("search %q vendor %q: %v more=%v, want %s", c.q, c.vendor, got, more, c.want)
		}
	}
	if pts, more, err := s.SearchPoints("net-", "", 2); err != nil || len(pts) != 2 || !more {
		t.Errorf("limited search: %d points, more=%v, err=%v", len(pts), more, err)
	}
}

func TestParseChunkRejectsNonsense(t *testing.T) {
	for _, s := range []string{"", "ap", "1_2", "1_2:", "1_2:car", "1:ap", "x_2:ap", "all:ap", "1_2:evidence", "1_2_3:ap", "1_2;:ap"} {
		if c, err := ParseChunk(s); err == nil {
			t.Errorf("ParseChunk(%q) = %v", s, c)
		}
	}
}

func TestRegionQueriesUseTheirIndexes(t *testing.T) {
	s := openTestStore(t)
	plan := queryPlan(t, s.db, `SELECT e.bssid`+pointsFrom+` WHERE `+regionRow+` = ? AND `+regionCol+` = ?`, 1, 2)
	if !strings.Contains(plan, "idx_estimates_region") || strings.Contains(plan, "SCAN") {
		t.Errorf("region plan: %s", plan)
	}
}

func TestDeviceDetailDescribesPeers(t *testing.T) {
	s := mapFixture(t)
	for i, peer := range []string{"a1:00:00:00:00:01", "ff:00:00:00:00:ff", "a6:00:00:00:00:06"} {
		if _, err := s.db.Exec(`INSERT INTO records (device_id, seq, received_at, type, bssid, associated_bssid, raw)
			VALUES ('dev', ?, 1700000000, 'surveillance_location', 'a2:00:00:00:00:02', ?, '{}')`, 10+i, peer); err != nil {
			t.Fatal(err)
		}
	}
	d, err := s.DeviceDetail("a2:00:00:00:00:02")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range d.APs {
		got[p.MAC[:2]] = fmt.Sprint(p.Vendor, "|", p.Kind, "|", p.Class, "|", p.SSID, "|", p.Located, "|", p.Lat)
	}
	want := map[string]string{"a1": "Acme 100%|ap||net-a1|true|38.901", "ff": "Unmapped|ap|||false|0", "a6": "||ALPR|net-a6|true|38.901"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("peers %v, want %v", got, want)
	}
}
