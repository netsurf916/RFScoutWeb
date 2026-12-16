package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

// within fails the test when fn takes longer than limit: the point of the
// tests below is that ingestion does not wait.
func within(t *testing.T, limit time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s did not finish within %s", what, limit)
	}
}

func TestOpenUsesWALAndAReadOnlyPool(t *testing.T) {
	s := openTestStore(t)
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v; want wal", mode, err)
	}
	if s.rd.db == s.db {
		t.Fatal("page queries share the writer's only connection")
	}
	if _, err := s.rd.db.Exec(`DELETE FROM devices`); err == nil {
		t.Fatal("the read pool accepted a write")
	}
}

// A device gives up on a request after 15 seconds. Page queries, however
// many and however slow, must not be what it waits for.
func TestIngestDoesNotWaitForPageQueries(t *testing.T) {
	s := openTestStore(t)
	approvedDevice(t, s, "dev")
	lat, lon := 38.9, -94.7
	if _, err := s.InsertRecords("dev", []Record{{Seq: 1, Type: "surveillance_location", BSSID: "00:40:8c:01:02:03", Lat: &lat, Lon: &lon}}); err != nil {
		t.Fatal(err)
	}

	// Occupy every read connection with a query that is still being read.
	for i := 0; i < readConns; i++ {
		rows, err := s.rd.Query(`SELECT seq FROM records`)
		if err != nil {
			t.Fatal(err)
		}
		if !rows.Next() {
			t.Fatal("no row to hold a read open on")
		}
		defer rows.Close()
	}

	within(t, 5*time.Second, "an upload behind busy page queries", func() {
		if _, _, err := s.EnrollDevice("dev", strings.Repeat("t", 32), "", ""); err != nil {
			t.Errorf("enroll: %v", err)
		}
		if _, err := s.AuthenticateDevice(strings.Repeat("t", 32)); err != nil {
			t.Errorf("authenticate: %v", err)
		}
		n, err := s.InsertRecords("dev", []Record{{Seq: 2, Type: "surveillance_location", BSSID: "00:40:8c:01:02:04", Lat: &lat, Lon: &lon}})
		if err != nil || n != 1 {
			t.Errorf("insert: %d, %v", n, err)
		}
	})
}

func TestWithContextStopsAnAbandonedPageQuery(t *testing.T) {
	s := openTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	var n int64
	var err error
	within(t, 10*time.Second, "a cancelled page query", func() {
		err = s.WithContext(ctx).rd.QueryRow(
			`WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 4000000000) SELECT count(*) FROM c`).Scan(&n)
	})
	if err == nil {
		t.Fatalf("query ran to completion (%d rows) after its context ended", n)
	}
	// The store itself is not bound to that request.
	if _, err := s.ListDevices(); err != nil {
		t.Fatalf("store unusable after a cancelled view: %v", err)
	}
}

func queryPlan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query(`EXPLAIN QUERY PLAN `+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	return strings.Join(plan, "; ")
}

// Both queries stalled the live server by visiting millions of capture
// sightings to reach a few thousand rows; each has an index that must be
// the one SQLite picks.
func TestStallingQueriesUseTheirIndexes(t *testing.T) {
	s := openTestStore(t)
	if plan := queryPlan(t, s.db, liveSourcesQuery+`) GROUP BY bssid`, "aa:aa:aa:aa:aa:aa"); !strings.Contains(plan, "idx_records_live_bssid") {
		t.Errorf("liveSources plan: %s", plan)
	}
	for _, q := range []string{
		`SELECT DISTINCT bssid FROM records WHERE type = 'wardrive_sighting' AND seq BETWEEN ? AND ?`,
		`DELETE FROM records WHERE type = 'wardrive_sighting' AND seq BETWEEN ? AND ?`,
	} {
		if plan := queryPlan(t, s.db, q, 1, 2); !strings.Contains(plan, "idx_records_type_seq") {
			t.Errorf("plan of %q: %s", q, plan)
		}
	}
}

func TestSaveAnalysisStoresACaptureLargerThanOneChunk(t *testing.T) {
	s := openTestStore(t)
	approvedDevice(t, s, "dev")
	hash := strings.Repeat("cd", 32)
	if err := s.SavePCAPImportMeta(hash, "dev", "long.pcapng", 100); err != nil {
		t.Fatal(err)
	}
	const n = 2*saveChunk + 7
	for range 2 { // the second run replaces the first's rows
		if _, err := s.SaveAnalysis(hash, "dev", testResult(n), nil); err != nil {
			t.Fatal(err)
		}
		lo, hi, _ := captureSeqRange(hash)
		var stored, first, last int64
		if err := s.db.QueryRow(`SELECT COUNT(*), MIN(seq), MAX(seq) FROM records WHERE type = 'wardrive_sighting' AND seq BETWEEN ? AND ?`,
			lo, hi).Scan(&stored, &first, &last); err != nil {
			t.Fatal(err)
		}
		if stored != n || first != lo || last != lo+n-1 {
			t.Fatalf("stored %d samples at seq %d..%d, want %d at %d..%d", stored, first, last, n, lo, lo+n-1)
		}
	}
	var version sql.NullInt64
	if err := s.db.QueryRow(`SELECT analyzer_version FROM pcap_imports WHERE hash = ?`, hash).Scan(&version); err != nil || !version.Valid {
		t.Fatalf("capture not marked analyzed: %v, %v", version, err)
	}
}
