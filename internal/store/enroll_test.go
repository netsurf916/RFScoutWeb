package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

const tokenA = "aaaaaaaaaaaaaaaaaaaaaaaa"
const tokenB = "bbbbbbbbbbbbbbbbbbbbbbbb"

func TestPendingTokenCannotBeReplaced(t *testing.T) {
	s := openTestStore(t)
	if st, err := s.EnrollDevice("dev1", tokenA, "real", "192.0.2.1"); err != nil || st != StatusPending {
		t.Fatalf("first enroll: %v %v", st, err)
	}
	if _, err := s.EnrollDevice("dev1", tokenB, "attacker", "198.51.100.1"); !errors.Is(err, ErrTokenMismatch) {
		t.Fatalf("different token: got %v, want ErrTokenMismatch", err)
	}
	if st, err := s.EnrollDevice("dev1", tokenA, "renamed", "192.0.2.1"); err != nil || st != StatusPending {
		t.Fatalf("same token re-knock: %v %v", st, err)
	}

	devices, err := s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	d := devices[0]
	if d.Nickname != "renamed" || d.EnrollIP != "192.0.2.1" || d.TokenFingerprint != TokenFingerprint(tokenA) {
		t.Fatalf("unexpected device row: %+v", d)
	}

	if err := s.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	if id, err := s.AuthenticateDevice(tokenA); err != nil || id != "dev1" {
		t.Fatalf("original token should authenticate: %q %v", id, err)
	}
	if _, err := s.AuthenticateDevice(tokenB); err == nil {
		t.Fatal("attacker token must not authenticate")
	}
}

func TestDeletePendingDevice(t *testing.T) {
	s := openTestStore(t)
	if _, err := s.EnrollDevice("dev1", tokenA, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePendingDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnrollDevice("dev1", tokenB, "", ""); err != nil {
		t.Fatalf("re-enroll after removal: %v", err)
	}
	if err := s.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePendingDevice("dev1"); err == nil {
		t.Fatal("approved devices must not be deletable")
	}
}

func TestPendingCap(t *testing.T) {
	s := openTestStore(t)
	for i := 0; i < MaxPendingDevices; i++ {
		if _, err := s.EnrollDevice(fmt.Sprintf("dev%d", i), tokenA, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.EnrollDevice("one-too-many", tokenA, "", ""); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("got %v, want ErrTooManyPending", err)
	}
	// An existing pending device can still re-knock at the cap.
	if _, err := s.EnrollDevice("dev0", tokenA, "", ""); err != nil {
		t.Fatalf("re-knock at cap: %v", err)
	}
}

func TestAuthenticateAdmin(t *testing.T) {
	s := openTestStore(t)
	if err := s.CreateOrUpdateAdminUser("admin", "secret"); err != nil {
		t.Fatal(err)
	}
	if !s.AuthenticateAdmin("admin", "secret") {
		t.Fatal("valid credentials rejected")
	}
	if s.AuthenticateAdmin("admin", "wrong") || s.AuthenticateAdmin("nobody", "secret") {
		t.Fatal("invalid credentials accepted")
	}
}

func TestOpenMigratesOldDevicesTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE devices (
		device_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, nickname TEXT,
		status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, approved_at INTEGER);
		INSERT INTO devices (device_id, token_hash, nickname, status, created_at) VALUES ('old', 'abcdef0123456789aa', NULL, 'approved', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open old database: %v", err)
	}
	defer s.Close()
	devices, err := s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].EnrollIP != "" || devices[0].TokenFingerprint != "abcd-ef01-2345-6789" {
		t.Fatalf("unexpected rows after migration: %+v", devices)
	}
}

func TestTokenFingerprintIs64Bits(t *testing.T) {
	// The first 16 hex digits of the full token hash, in four groups.
	full := hashToken(tokenA)
	want := full[0:4] + "-" + full[4:8] + "-" + full[8:12] + "-" + full[12:16]
	if got := TokenFingerprint(tokenA); got != want || len(got) != 19 {
		t.Fatalf("fingerprint %q, want %q", got, want)
	}
}
