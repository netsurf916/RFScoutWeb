package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func ptr[T any](v T) *T { return &v }

func TestOpenAddsAssociatedBSSIDToOldRecordsTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// The records table exactly as deployed before associated_bssid existed.
	if _, err := db.Exec(`CREATE TABLE records (
		id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, seq INTEGER NOT NULL,
		received_at INTEGER NOT NULL, type TEXT, utc INTEGER, lat REAL, lon REAL, bssid TEXT,
		ssid TEXT, rssi INTEGER, classification TEXT, raw TEXT, UNIQUE(device_id, seq));
		INSERT INTO records (device_id, seq, received_at, bssid) VALUES ('old', 1, 1, '00:11:22:33:44:55')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open old database: %v", err)
	}
	defer func() { s.Close() }() // the store open at the end, not this first one
	var oldValue sql.NullString
	if err := s.db.QueryRow(`SELECT associated_bssid FROM records WHERE seq = 1`).Scan(&oldValue); err != nil {
		t.Fatal(err)
	}
	if oldValue.Valid {
		t.Fatalf("existing row gained an association: %q", oldValue.String)
	}
	var index string
	if err := s.db.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_records_associated_bssid'`).Scan(&index); err != nil {
		t.Fatalf("association index missing: %v", err)
	}
	// Reopening an already-migrated database is a no-op.
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatalf("reopen migrated database: %v", err)
	}
}

func TestAssociationsGroupStationsByAP(t *testing.T) {
	s := openTestStore(t)
	if _, _, err := s.EnrollDevice("dev1", tokenA, "n", ""); err != nil {
		t.Fatal(err)
	}
	const ap = "a0:b1:c2:d3:e4:f5"
	const otherAP = "10:20:30:40:50:60"
	recs := []Record{
		// The AP's own sighting supplies its SSID.
		{Seq: 1, Type: "wardrive_sighting", BSSID: ap, SSID: "HomeNet", UTC: ptr(int64(100))},
		{Seq: 2, Type: "surveillance_location", BSSID: "02:11:22:33:44:55", AssociatedBSSID: ap,
			Classification: "Camera / doorbell", UTC: ptr(int64(200)), Lat: ptr(1.0), Lon: ptr(2.0)},
		{Seq: 3, Type: "surveillance_location", BSSID: "02:11:22:33:44:55", AssociatedBSSID: ap,
			Classification: "Camera / doorbell", UTC: ptr(int64(300)), Lat: ptr(1.0), Lon: ptr(2.0)},
		{Seq: 4, Type: "surveillance_location", BSSID: "02:66:77:88:99:aa", AssociatedBSSID: ap,
			UTC: ptr(int64(250))},
		{Seq: 5, Type: "surveillance_location", BSSID: "02:aa:bb:cc:dd:ee", AssociatedBSSID: otherAP,
			UTC: ptr(int64(50))},
		// No association: never grouped.
		{Seq: 6, Type: "surveillance_location", BSSID: "02:00:00:00:00:01", UTC: ptr(int64(400))},
	}
	if n, err := s.InsertRecords("dev1", recs); err != nil || n != len(recs) {
		t.Fatalf("insert: %d %v", n, err)
	}

	groups, err := s.Associations()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || groups[0].BSSID != ap || groups[1].BSSID != otherAP {
		t.Fatalf("groups (newest first): %+v", groups)
	}
	g := groups[0]
	if g.SSID != "HomeNet" || len(g.Stations) != 2 {
		t.Fatalf("AP group: %+v", g)
	}
	cam := g.Stations[0]
	if cam.BSSID != "02:11:22:33:44:55" || cam.Records != 2 || cam.Classification != "Camera / doorbell" ||
		cam.LastSeen.Unix() != 300 {
		t.Fatalf("camera station: %+v", cam)
	}
	if groups[1].SSID != "" || len(groups[1].Stations) != 1 {
		t.Fatalf("other AP group: %+v", groups[1])
	}
}

func TestAssociationsChronologyIsPerRecord(t *testing.T) {
	s := openTestStore(t)
	if _, _, err := s.EnrollDevice("dev1", tokenA, "n", ""); err != nil {
		t.Fatal(err)
	}
	const ap = "a0:b1:c2:d3:e4:f5"
	const station = "02:11:22:33:44:55"
	// One batch, so every row shares received_at: the classification and
	// SSID must still come from the chronologically latest record.
	recs := []Record{
		{Seq: 1, BSSID: ap, SSID: "OldName", UTC: ptr(int64(10))},
		{Seq: 2, BSSID: ap, SSID: "NewName", UTC: ptr(int64(20))},
		{Seq: 3, BSSID: station, AssociatedBSSID: ap, Classification: "Tracker", UTC: ptr(int64(30))},
		{Seq: 4, BSSID: station, AssociatedBSSID: ap, Classification: "Camera / doorbell", UTC: ptr(int64(40))},
		{Seq: 5, BSSID: station, AssociatedBSSID: ap, Classification: "Drone"}, // no utc: falls back to received_at
	}
	if _, err := s.InsertRecords("dev1", recs); err != nil {
		t.Fatal(err)
	}
	groups, err := s.Associations()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].SSID != "NewName" || len(groups[0].Stations) != 1 {
		t.Fatalf("groups: %+v", groups)
	}
	st := groups[0].Stations[0]
	// The utc-less record was received now, far later than utc 40.
	if st.Classification != "Drone" || st.LastSeen.Unix() <= 40 {
		t.Fatalf("station chronology: %+v", st)
	}
}
