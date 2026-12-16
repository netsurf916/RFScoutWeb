// Package store is the SQLite-backed persistence layer for devices and
// ingested records.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"

	"github.com/netsurf916/RFScoutWeb/internal/analysis"
	"github.com/netsurf916/RFScoutWeb/internal/geo"
)

//go:embed schema.sql
var schemaSQL string

const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRevoked  = "revoked"
)

// Store wraps the SQLite database.
//
// It keeps two handles on the same file. Ingestion must never wait for a
// page to render: a device gives up on a request after 15 seconds, and
// one slow map query used to hold the only connection for minutes.
type Store struct {
	// db is the only handle that writes, and holds a single connection.
	// Device ingestion (enroll, authenticate, insert) does everything on
	// it, so it queues behind short write transactions and nothing else.
	db *sql.DB
	// rd answers the map and admin pages and the background workers'
	// lookups from a pool of read-only connections. The database is in
	// WAL mode, so these neither block the writer nor are blocked by it.
	rd reader
}

// readConns bounds how many page queries run at once.
const readConns = 4

// reader runs read-only queries bound to one context, so a query whose
// client has gone away is interrupted instead of running to completion.
type reader struct {
	db  *sql.DB
	ctx context.Context
}

func (r reader) Query(query string, args ...any) (*sql.Rows, error) {
	return r.db.QueryContext(r.ctx, query, args...)
}

func (r reader) QueryRow(query string, args ...any) *sql.Row {
	return r.db.QueryRowContext(r.ctx, query, args...)
}

// queryer is where a lookup runs: the writer handle, a transaction on it,
// or the read pool.
type queryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// WithContext returns a view of the store whose page queries stop when
// ctx ends. Handlers pass the request's context, so a reload or a proxy
// timeout frees the connection the abandoned query was using.
func (s *Store) WithContext(ctx context.Context) *Store {
	view := *s
	view.rd.ctx = ctx
	return &view
}

// Open opens (creating if necessary) the SQLite database at path and
// applies the schema.
func Open(path string) (*Store, error) {
	// A caller that supplies its own DSN parameters, or an in-memory
	// database (private to one connection), gets the single handle only.
	private := strings.Contains(path, "?") || strings.Contains(path, ":memory:")
	dsn := path
	if !private {
		// busy_timeout: wait for another process's write (a CLI command
		// such as reanalyze running beside the server) instead of failing
		// with SQLITE_BUSY. WAL: readers and the writer do not block each
		// other. _txlock: take the write lock when a transaction begins,
		// where busy_timeout applies, rather than at its first write,
		// where it does not. journal_size_limit: shrink the log again
		// after a large transaction.
		dsn += "?_pragma=busy_timeout(15000)&_pragma=journal_mode(WAL)&_pragma=journal_size_limit(67108864)" +
			"&_pragma=cache_size(-32768)&_txlock=immediate"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	// SQLite only tolerates one writer at a time; keep this process from
	// handing out concurrent connections that would otherwise serialize
	// behind SQLITE_BUSY errors.
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := ensureColumn(db, "devices", "enroll_ip", "TEXT"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if err := ensureColumn(db, "devices", "last_knock_at", "INTEGER"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if err := ensureColumn(db, "devices", "enrollment_id", "TEXT"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if err := ensureColumn(db, "records", "associated_bssid", "TEXT"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	// Created here, not in schema.sql: on an older database the column only
	// exists once ensureColumn has run.
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_records_associated_bssid ON records(associated_bssid)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	// Both were found from stalls on a 3.5-million-row table, where nearly
	// every row is a capture sighting. Without the first, replacing one
	// capture's sightings visited every sighting of every capture, inside
	// the write transaction. Without the second, liveSources walked the
	// whole table in address order to reach the few rows that are not
	// capture sightings. Building them scans the table once.
	for _, q := range []string{
		`CREATE INDEX IF NOT EXISTS idx_records_type_seq ON records(type, seq)`,
		`CREATE INDEX IF NOT EXISTS idx_records_live_bssid ON records(bssid)
			WHERE type <> 'wardrive_sighting' AND bssid IS NOT NULL`,
	} {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate schema: %w", err)
		}
	}
	if err := migrateDeviceData(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if err := migrateAnalysis(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if err := ensureColumn(db, "bssid_estimates", "uncertainty_meters", "REAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	for _, q := range regionIndexes {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate schema: %w", err)
		}
	}
	s := &Store{db: db, rd: reader{db: db, ctx: context.Background()}}
	if err := s.issueMissingEnrollmentIDs(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if err := s.lowercaseLegacyBSSIDs(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if err := s.migrateLora(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if !private {
		// Opened last: the migrations above ran on the writer alone.
		rdb, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(15000)&_pragma=query_only(1)&_pragma=cache_size(-16384)")
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("open db for reading: %w", err)
		}
		rdb.SetMaxOpenConns(readConns)
		s.rd.db = rdb
	}
	return s, nil
}

// lowercaseLegacyBSSIDs normalizes addresses stored before ingestion
// lowercased them, so they join with lowercased associated_bssid values
// and do not split one BSSID's evidence across letter cases. It is a no-op
// once every row is lowercase; when it changes anything, the derived
// estimates are rebuilt from the normalized records.
func (s *Store) lowercaseLegacyBSSIDs() error {
	res, err := s.db.Exec(`UPDATE records SET bssid = lower(bssid) WHERE bssid <> lower(bssid)`)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	if _, err := s.db.Exec(`DELETE FROM bssid_estimates WHERE bssid <> lower(bssid)`); err != nil {
		return err
	}
	_, err = s.RecomputeAllEstimates()
	return err
}

// ensureColumn adds column to table if an older database predates it.
// CREATE TABLE IF NOT EXISTS never alters an existing table, so columns
// added after first deployment need this.
func ensureColumn(db *sql.DB, table, column, decl string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	_, err = db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, decl))
	return err
}

// Close closes both handles. Closing the last connection also folds the
// write-ahead log back into the database file.
func (s *Store) Close() error {
	var rerr error
	if s.rd.db != s.db {
		rerr = s.rd.db.Close()
	}
	return errors.Join(rerr, s.db.Close())
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TokenFingerprint is the short, human-comparable form of a device token:
// the first eight bytes of sha256(token) as "xxxx-xxxx-xxxx-xxxx". The
// admin page shows it next to each enrollment so an administrator can
// check it against the fingerprint the device itself displays before
// approving. It is 64 bits because the device shows it in the open: with
// 32 bits, finding a different token with the same fingerprint took only
// about 2^32 hashes, letting an attacker enroll first under a broadcast
// device ID and still pass the administrator's comparison.
func TokenFingerprint(token string) string {
	return fingerprintFromHash(hashToken(token))
}

func fingerprintFromHash(tokenHash string) string {
	if len(tokenHash) < 16 {
		return ""
	}
	return tokenHash[:4] + "-" + tokenHash[4:8] + "-" + tokenHash[8:12] + "-" + tokenHash[12:16]
}

// Device is a device's enrollment record (never includes the raw token).
type Device struct {
	DeviceID         string
	Nickname         string
	Status           string
	TokenFingerprint string
	EnrollIP         string // client address of the first enrollment knock
	CreatedAt        time.Time
	ApprovedAt       *time.Time
}

// MaxPendingDevices bounds how many unapproved enrollments may exist at
// once. /enroll is unauthenticated, so without a cap anyone could grow
// the devices table (and the admin page) without limit.
const MaxPendingDevices = 50

// MaxPendingPerAddress bounds pending enrollments from one client
// address, so a single source cannot fill MaxPendingDevices by itself.
const MaxPendingPerAddress = 3

// PendingTTL is how long a pending enrollment survives without a knock.
// A real device re-knocks on every upload attempt; abandoned or hostile
// entries expire instead of holding a slot until an administrator
// removes them.
const PendingTTL = 24 * time.Hour

var (
	// ErrTokenMismatch is returned when a pending device_id knocks with a
	// different token than the one it first enrolled with.
	ErrTokenMismatch = errors.New("device_id is already pending with a different token")
	// ErrTooManyPending is returned when a new device_id would exceed
	// MaxPendingDevices.
	ErrTooManyPending = errors.New("too many pending enrollments")
)

// newEnrollmentID returns 128 random bits as 32 lowercase hex digits.
func newEnrollmentID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

// issueMissingEnrollmentIDs gives every approved device approved before
// enrollment IDs existed one of its own.
func (s *Store) issueMissingEnrollmentIDs() error {
	return s.withTx(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT device_id FROM devices WHERE status = ? AND enrollment_id IS NULL`, StatusApproved)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			enrollmentID, err := newEnrollmentID()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE devices SET enrollment_id = ? WHERE device_id = ?`, enrollmentID, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// EnrollDevice handles a device's enrollment "knock". It returns the
// device's resulting status and, once approved, the enrollment ID that
// approval issued (empty otherwise). A first-time device_id is recorded as
// pending together with the token it presented, and that token is then
// fixed: a later knock for the same pending device_id with a different
// token gets ErrTokenMismatch rather than replacing it. Otherwise anyone
// who learned a device_id (it is derived from the device's MAC address,
// which the device broadcasts) could swap in their own token while the
// real device waits for approval, and the administrator would approve the
// attacker's token. A device that genuinely lost its token is fixed by an
// administrator removing the pending entry (DeletePendingDevice). An
// approved or revoked device's stored token is never replaced either.
func (s *Store) EnrollDevice(deviceID, token, nickname, clientIP string) (status, enrollmentID string, err error) {
	now := time.Now().Unix()
	tokenHash := hashToken(token)

	err = s.withTx(func(tx *sql.Tx) error {
		// Expire stale pending rows first, including one for this very
		// device_id: otherwise a hostile pending entry with a different
		// token would keep answering ErrTokenMismatch after PendingTTL.
		if _, err := tx.Exec(`DELETE FROM devices WHERE status = ? AND COALESCE(last_knock_at, created_at) < ?`,
			StatusPending, now-int64(PendingTTL/time.Second)); err != nil {
			return err
		}
		var existingStatus, existingHash string
		var existingEnrollment sql.NullString
		err := tx.QueryRow(`SELECT status, token_hash, enrollment_id FROM devices WHERE device_id = ?`, deviceID).
			Scan(&existingStatus, &existingHash, &existingEnrollment)
		switch {
		case err == sql.ErrNoRows:
			if clientIP != "" {
				var fromAddress int
				if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE status = ? AND enroll_ip = ?`,
					StatusPending, clientIP).Scan(&fromAddress); err != nil {
					return err
				}
				if fromAddress >= MaxPendingPerAddress {
					return ErrTooManyPending
				}
			}
			var pending int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE status = ?`, StatusPending).Scan(&pending); err != nil {
				return err
			}
			if pending >= MaxPendingDevices {
				return ErrTooManyPending
			}
			_, err = tx.Exec(
				`INSERT INTO devices (device_id, token_hash, nickname, status, created_at, enroll_ip, last_knock_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				deviceID, tokenHash, nickname, StatusPending, now, nullableString(clientIP), now,
			)
			status = StatusPending
			return err
		case err != nil:
			return err
		case existingStatus == StatusPending:
			if subtle.ConstantTimeCompare([]byte(existingHash), []byte(tokenHash)) != 1 {
				return ErrTokenMismatch
			}
			_, err = tx.Exec(`UPDATE devices SET nickname = ?, last_knock_at = ? WHERE device_id = ?`, nickname, now, deviceID)
			status = StatusPending
			return err
		default:
			// approved or revoked: leave the stored token alone.
			status = existingStatus
			if status == StatusApproved {
				enrollmentID = existingEnrollment.String
			}
			return nil
		}
	})
	return status, enrollmentID, err
}

// DeletePendingDevice removes a still-pending enrollment so the device_id
// can enroll again from scratch (for example after the device lost its
// token, or to discard an enrollment the administrator does not
// recognize). Approved and revoked devices cannot be deleted this way:
// they may own records, and revocation must stay permanent.
func (s *Store) DeletePendingDevice(deviceID string) error {
	res, err := s.db.Exec(`DELETE FROM devices WHERE device_id = ? AND status = ?`, deviceID, StatusPending)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no pending device %q", deviceID)
	}
	return nil
}

// ApproveDevice marks a pending device approved and issues it a fresh
// enrollment ID. It is a no-op if the device is already approved, and
// refuses a revoked device.
func (s *Store) ApproveDevice(deviceID string) error {
	return s.withTx(func(tx *sql.Tx) error {
		var status string
		if err := tx.QueryRow(`SELECT status FROM devices WHERE device_id = ?`, deviceID).Scan(&status); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("unknown device %q", deviceID)
			}
			return err
		}
		if status == StatusRevoked {
			return fmt.Errorf("device %q is revoked; cannot approve", deviceID)
		}
		if status == StatusApproved {
			return nil
		}
		enrollmentID, err := newEnrollmentID()
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE devices SET status = ?, approved_at = ?, enrollment_id = ? WHERE device_id = ?`,
			StatusApproved, time.Now().Unix(), enrollmentID, deviceID)
		return err
	})
}

// RevokeDevice marks a device revoked regardless of its current status.
func (s *Store) RevokeDevice(deviceID string) error {
	res, err := s.db.Exec(`UPDATE devices SET status = ? WHERE device_id = ?`, StatusRevoked, deviceID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("unknown device %q", deviceID)
	}
	return nil
}

// ListDevices returns every enrolled device, newest first.
func (s *Store) ListDevices() ([]Device, error) {
	rows, err := s.rd.Query(`SELECT device_id, COALESCE(nickname, ''), status, token_hash, COALESCE(enroll_ip, ''),
		created_at, approved_at FROM devices ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Device
	for rows.Next() {
		var d Device
		var tokenHash string
		var createdAt int64
		var approvedAt sql.NullInt64
		if err := rows.Scan(&d.DeviceID, &d.Nickname, &d.Status, &tokenHash, &d.EnrollIP, &createdAt, &approvedAt); err != nil {
			return nil, err
		}
		d.TokenFingerprint = fingerprintFromHash(tokenHash)
		d.CreatedAt = time.Unix(createdAt, 0)
		if approvedAt.Valid {
			t := time.Unix(approvedAt.Int64, 0)
			d.ApprovedAt = &t
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// AuthenticateDevice resolves a bearer token to its device_id, only if
// that device is currently approved.
func (s *Store) AuthenticateDevice(token string) (deviceID string, err error) {
	err = s.db.QueryRow(
		`SELECT device_id FROM devices WHERE token_hash = ? AND status = ?`,
		hashToken(token), StatusApproved,
	).Scan(&deviceID)
	return deviceID, err
}

// CreateOrUpdateAdminUser hashes password and stores (or replaces) the
// admin_users row for username. Used by `rfscoutweb create-user`.
func (s *Store) CreateOrUpdateAdminUser(username, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	_, err = s.db.Exec(`
		INSERT INTO admin_users (username, password_hash, created_at) VALUES (?, ?, ?)
		ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash`,
		username, string(hash), time.Now().Unix())
	return err
}

// DeleteAdminUser removes an admin account.
func (s *Store) DeleteAdminUser(username string) error {
	res, err := s.db.Exec(`DELETE FROM admin_users WHERE username = ?`, username)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("unknown admin user %q", username)
	}
	return nil
}

// ListAdminUsernames returns every admin username, for `rfscoutweb list-users`.
func (s *Store) ListAdminUsernames() ([]string, error) {
	rows, err := s.db.Query(`SELECT username FROM admin_users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// AuthenticateAdmin reports whether username/password match a stored
// admin account.
//
// An unknown username still pays for one bcrypt comparison against a
// dummy hash, so response timing does not reveal which usernames exist.
func (s *Store) AuthenticateAdmin(username, password string) bool {
	var hash string
	if err := s.db.QueryRow(`SELECT password_hash FROM admin_users WHERE username = ?`, username).Scan(&hash); err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash(), []byte(password))
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

var dummyPasswordHash = sync.OnceValue(func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("rfscoutweb-unknown-user"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return h
})

// Record is one ingested detection/location record, mirroring RFScout's
// on-device JSONL envelope (type/utc/lat/lon) plus the fields the map
// needs. Seq is the device's own per-record sequence number, used as an
// idempotency key so a retried batch never double-inserts.
type Record struct {
	Seq             int64           `json:"seq"`
	Type            string          `json:"type,omitempty"`
	UTC             *int64          `json:"utc,omitempty"`
	Lat             *float64        `json:"lat,omitempty"`
	Lon             *float64        `json:"lon,omitempty"`
	BSSID           string          `json:"bssid,omitempty"`
	AssociatedBSSID string          `json:"associated_bssid,omitempty"` // Wi-Fi station: the AP it was last seen talking to
	SSID            string          `json:"ssid,omitempty"`
	RSSI            *int            `json:"rssi,omitempty"`
	Classification  string          `json:"classification,omitempty"`
	Raw             json.RawMessage `json:"raw,omitempty"`
}

// InsertRecords stores recs for deviceID, skipping any (device_id, seq)
// already on file. It returns how many were newly inserted. For every
// BSSID that gained a new geotagged record, it then recomputes that
// BSSID's position estimate from its *entire* stored history (this batch
// plus everything received before it), not just the new records.
func (s *Store) InsertRecords(deviceID string, recs []Record) (inserted int, err error) {
	touched := map[string]bool{}

	err = s.withTx(func(tx *sql.Tx) error {
		stmt, err := tx.Prepare(`
			INSERT INTO records (device_id, seq, received_at, type, utc, lat, lon, bssid, associated_bssid, ssid, rssi, classification, raw)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, seq) DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		now := time.Now().Unix()
		for _, r := range recs {
			// Every ingestion path (records and pcap import) stores addresses
			// lowercased; the /v1/records handler also rejects malformed ones.
			r.BSSID = strings.ToLower(r.BSSID)
			r.AssociatedBSSID = strings.ToLower(r.AssociatedBSSID)
			var rawText any
			if len(r.Raw) > 0 {
				rawText = string(r.Raw)
			}
			res, err := stmt.Exec(deviceID, r.Seq, now, nullableString(r.Type), r.UTC, r.Lat, r.Lon,
				nullableString(r.BSSID), nullableString(r.AssociatedBSSID), nullableString(r.SSID), r.RSSI,
				nullableString(r.Classification), rawText)
			if err != nil {
				return fmt.Errorf("insert seq %d: %w", r.Seq, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				inserted++
				if r.BSSID != "" && r.Lat != nil && r.Lon != nil {
					touched[r.BSSID] = true
				}
			}
		}
		return nil
	})
	if err != nil {
		return inserted, err
	}

	for bssid := range touched {
		// Looked up on the writer, not the read pool: an upload must not
		// wait for page queries to finish.
		if err := s.recomputeEstimate(s.db, bssid); err != nil {
			return inserted, fmt.Errorf("recompute estimate for %q: %w", bssid, err)
		}
	}
	return inserted, nil
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// BSSIDPoint summarizes everything known about one BSSID for the map. It
// is read directly from the bssid_estimates table, which InsertRecords
// keeps up to date — it is never computed on the fly from raw records at
// request time.
type BSSIDPoint struct {
	BSSID          string
	SSID           string
	Classification string
	Observations   int
	BestRSSI       *int
	LastSeen       time.Time
	CenterLat      float64
	CenterLon      float64
	RadiusMeters   float64 // observed footprint; what the map draws
	// UncertaintyMeters is how far off the center may be. Estimates
	// cached before it existed report their radius here until the
	// background refresh (RecomputeEstimatesIfStale) rewrites them.
	UncertaintyMeters float64
	Method            string
}

// BSSIDSummary returns every BSSID's current position estimate.
func (s *Store) BSSIDSummary() ([]BSSIDPoint, error) {
	return s.bssidPoints("")
}

func (s *Store) bssidPoints(where string, args ...any) ([]BSSIDPoint, error) {
	rows, err := s.rd.Query(`
		SELECT bssid, center_lat, center_lon, radius_meters, COALESCE(uncertainty_meters, radius_meters), method,
		       observations, best_rssi, ssid, classification, last_seen
		FROM bssid_estimates `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BSSIDPoint
	for rows.Next() {
		var p BSSIDPoint
		var lastSeen int64
		var ssid, classification sql.NullString
		if err := rows.Scan(&p.BSSID, &p.CenterLat, &p.CenterLon, &p.RadiusMeters, &p.UncertaintyMeters, &p.Method,
			&p.Observations, &p.BestRSSI, &ssid, &classification, &lastSeen); err != nil {
			return nil, err
		}
		p.SSID = ssid.String
		p.Classification = classification.String
		p.LastSeen = time.Unix(lastSeen, 0)
		out = append(out, p)
	}
	return out, rows.Err()
}

// RecomputeEstimateForBSSID reloads every stored geotagged record for
// bssid (its complete history, not just recently arrived ones) and
// recomputes its position estimate, replacing whatever was cached in
// bssid_estimates before. The raw records themselves are never touched —
// this only rebuilds the derived, disposable estimate cache from them.
//
// A likely-randomized address (see isLikelyRandomMAC) never gets an
// estimate: it may belong to a different physical device each time it's
// seen, so accumulating evidence under it as if it were one stable
// thing is misleading, not just noisy. Its raw records are untouched -
// only this derived cache entry is withheld/removed.
func (s *Store) RecomputeEstimateForBSSID(bssid string) error {
	return s.recomputeEstimate(s.rd, bssid)
}

// recomputeEstimate reads bssid's history through q and writes the new
// estimate as one statement on the writer, so a background pass over many
// BSSIDs holds the writer only for those single statements.
func (s *Store) recomputeEstimate(q queryer, bssid string) error {
	if isLikelyRandomMAC(bssid) && !isStaticRandomBLE(q, bssid) {
		_, err := s.db.Exec(`DELETE FROM bssid_estimates WHERE bssid = ?`, bssid)
		return err
	}

	rows, err := q.Query(
		`SELECT lat, lon, rssi FROM records WHERE bssid = ? AND lat IS NOT NULL AND lon IS NOT NULL`, bssid)
	if err != nil {
		return err
	}
	var samples []geo.Sample
	for rows.Next() {
		var lat, lon float64
		var rssi sql.NullInt64
		if err := rows.Scan(&lat, &lon, &rssi); err != nil {
			rows.Close()
			return err
		}
		sample := geo.Sample{Lat: lat, Lon: lon}
		if rssi.Valid {
			v := int(rssi.Int64)
			sample.RSSI = &v
		}
		samples = append(samples, sample)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	if len(samples) == 0 {
		// Nothing left to estimate from (shouldn't normally happen, since
		// callers only recompute a BSSID right after inserting a
		// geotagged record for it, but stay defensive).
		_, err := s.db.Exec(`DELETE FROM bssid_estimates WHERE bssid = ?`, bssid)
		return err
	}

	est := geo.EstimatePosition(samples)

	if est.Method == geo.MethodRejected {
		// Enough RSSI-bearing samples existed to attempt a fit, but the
		// best fit still missed by far more than the RSSI itself implied
		// it should - the data rules out a single fixed point (riding
		// along with the receiver is the likely explanation, confirmed
		// against a real capture: one BSSID was heard continuously for
		// 11+ minutes across 4.7km of driving with no approach/recede
		// RSSI peak). Same withhold-the-estimate treatment as a
		// randomized address: nothing here is worth plotting as fixed.
		_, err := s.db.Exec(`DELETE FROM bssid_estimates WHERE bssid = ?`, bssid)
		return err
	}

	var observations int
	var bestRSSI sql.NullInt64
	var lastSeen int64
	var ssid, classification sql.NullString
	err = q.QueryRow(`
		SELECT COUNT(*), MAX(rssi), COALESCE(MAX(utc), MAX(received_at)),
		       (SELECT ssid FROM records WHERE bssid = ? AND ssid IS NOT NULL ORDER BY received_at DESC LIMIT 1),
		       (SELECT classification FROM records WHERE bssid = ? AND classification IS NOT NULL ORDER BY received_at DESC LIMIT 1)
		FROM records WHERE bssid = ? AND lat IS NOT NULL AND lon IS NOT NULL`,
		bssid, bssid, bssid,
	).Scan(&observations, &bestRSSI, &lastSeen, &ssid, &classification)
	if err != nil {
		return err
	}

	_, err = s.db.Exec(`
		INSERT INTO bssid_estimates (bssid, center_lat, center_lon, radius_meters, uncertainty_meters, method, observations, best_rssi, ssid, classification, last_seen, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(bssid) DO UPDATE SET
			center_lat = excluded.center_lat, center_lon = excluded.center_lon,
			radius_meters = excluded.radius_meters, uncertainty_meters = excluded.uncertainty_meters, method = excluded.method,
			observations = excluded.observations, best_rssi = excluded.best_rssi,
			ssid = excluded.ssid, classification = excluded.classification,
			last_seen = excluded.last_seen, updated_at = excluded.updated_at`,
		bssid, est.Lat, est.Lon, est.RadiusMeters, est.UncertaintyMeters, est.Method, observations, bestRSSI, ssid, classification, lastSeen, time.Now().Unix())
	return err
}

// Association is one AP BSSID and the stations recorded talking to it.
type Association struct {
	BSSID    string // the AP
	SSID     string // most recent SSID recorded for the AP itself, if any
	Stations []AssociatedStation
}

// AssociatedStation is one station's records under an Association.
type AssociatedStation struct {
	BSSID          string // the station's own address
	Classification string // most recent classification on its records
	Records        int
	LastSeen       time.Time
}

// Associations groups every record that carries an associated_bssid by
// that AP, newest-seen AP first. It reads records directly; nothing is
// cached, so it always reflects everything ingested so far. Chronology is
// each record's own utc, falling back to received_at per record, with id
// breaking ties between records received in the same second.
func (s *Store) Associations() ([]Association, error) {
	rows, err := s.rd.Query(`
		SELECT r.associated_bssid, r.bssid, COUNT(*),
		       MAX(COALESCE(r.utc, r.received_at)),
		       (SELECT classification FROM records c
		         WHERE c.bssid = r.bssid AND c.associated_bssid = r.associated_bssid
		           AND c.classification IS NOT NULL
		         ORDER BY COALESCE(c.utc, c.received_at) DESC, c.id DESC LIMIT 1),
		       (SELECT ssid FROM records a
		         WHERE a.bssid = r.associated_bssid AND a.ssid IS NOT NULL
		         ORDER BY COALESCE(a.utc, a.received_at) DESC, a.id DESC LIMIT 1)
		FROM records r
		WHERE r.associated_bssid IS NOT NULL AND r.bssid IS NOT NULL
		GROUP BY r.associated_bssid, r.bssid
		ORDER BY r.associated_bssid, r.bssid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Association
	for rows.Next() {
		var ap, station string
		var count int
		var lastSeen int64
		var classification, ssid sql.NullString
		if err := rows.Scan(&ap, &station, &count, &lastSeen, &classification, &ssid); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].BSSID != ap {
			out = append(out, Association{BSSID: ap, SSID: ssid.String})
		}
		group := &out[len(out)-1]
		group.Stations = append(group.Stations, AssociatedStation{
			BSSID:          station,
			Classification: classification.String,
			Records:        count,
			LastSeen:       time.Unix(lastSeen, 0).UTC(),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		return latestSeen(out[i]).After(latestSeen(out[j]))
	})
	return out, nil
}

func latestSeen(a Association) time.Time {
	var latest time.Time
	for _, st := range a.Stations {
		if st.LastSeen.After(latest) {
			latest = st.LastSeen
		}
	}
	return latest
}

// RecomputeAllEstimates recomputes every BSSID's estimate from scratch.
// Used by `rfscoutweb recompute-estimates` to backfill bssid_estimates
// for records that were ingested before this table existed, or after
// changing the estimation algorithm itself. It returns how many BSSIDs
// were processed.
func (s *Store) RecomputeAllEstimates() (int, error) {
	rows, err := s.rd.Query(`SELECT DISTINCT bssid FROM records WHERE bssid IS NOT NULL AND lat IS NOT NULL AND lon IS NOT NULL`)
	if err != nil {
		return 0, err
	}
	var bssids []string
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			rows.Close()
			return 0, err
		}
		bssids = append(bssids, b)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	for _, b := range bssids {
		if err := s.RecomputeEstimateForBSSID(b); err != nil {
			return 0, fmt.Errorf("recompute %q: %w", b, err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO estimator_state (id, version) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET version = excluded.version`, geo.Version); err != nil {
		return 0, err
	}
	return len(bssids), nil
}

// EstimatesStale reports whether bssid_estimates was last fully rebuilt
// by a different estimator version than this build's geo.Version (or
// never, as on a database that predates estimator_state).
func (s *Store) EstimatesStale() (bool, error) {
	var v int
	err := s.db.QueryRow(`SELECT version FROM estimator_state WHERE id = 1`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return v != geo.Version, nil
}

// RecomputeEstimatesIfStale rebuilds every estimate when EstimatesStale,
// returning how many BSSIDs it recomputed (0 when already current). The
// server runs it in the background at startup, so an upgrade refreshes
// the map without blocking it: estimates are replaced one BSSID at a
// time, and ingestion meanwhile keeps recomputing the ones it touches.
// The version is recorded only after the whole pass, so an interrupted
// pass runs again on the next start.
func (s *Store) RecomputeEstimatesIfStale() (int, error) {
	stale, err := s.EstimatesStale()
	if err != nil || !stale {
		return 0, err
	}
	return s.RecomputeAllEstimates()
}

// PCAPImport is one archived raw PCAPNG upload's metadata; the file
// itself lives on disk under the configured archive directory, named by
// this same Hash.
type PCAPImport struct {
	Hash       string
	DeviceID   string
	Filename   string
	SizeBytes  int64
	UploadedAt time.Time

	Analyzed        bool // analyzed by the current analysis.Version
	AnalyzerVersion int
	AnalysisError   string
}

// SavePCAPImportMeta records (or updates, for a repeat upload of the
// same content) one archived capture's metadata. The caller is
// responsible for actually writing the file to disk; this only tracks
// it.
func (s *Store) SavePCAPImportMeta(hash, deviceID, filename string, sizeBytes int64) error {
	_, err := s.db.Exec(`
		INSERT INTO pcap_imports (hash, device_id, filename, size_bytes, uploaded_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(hash) DO UPDATE SET
			device_id = excluded.device_id, filename = excluded.filename,
			size_bytes = excluded.size_bytes, uploaded_at = excluded.uploaded_at`,
		hash, deviceID, nullableString(filename), sizeBytes, time.Now().Unix())
	return err
}

// ListPCAPImports returns every archived capture's metadata, newest
// first.
func (s *Store) ListPCAPImports() ([]PCAPImport, error) {
	rows, err := s.rd.Query(`SELECT hash, device_id, filename, size_bytes, uploaded_at,
		COALESCE(analyzer_version, 0), COALESCE(analysis_error, '')
		FROM pcap_imports ORDER BY uploaded_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PCAPImport
	for rows.Next() {
		var p PCAPImport
		var filename sql.NullString
		var uploadedAt int64
		if err := rows.Scan(&p.Hash, &p.DeviceID, &filename, &p.SizeBytes, &uploadedAt, &p.AnalyzerVersion, &p.AnalysisError); err != nil {
			return nil, err
		}
		p.Filename = filename.String
		p.UploadedAt = time.Unix(uploadedAt, 0)
		p.Analyzed = p.AnalyzerVersion == analysis.Version
		out = append(out, p)
	}
	return out, rows.Err()
}

// isLikelyRandomMAC reports whether mac (format "xx:xx:xx:xx:xx:xx") has
// its multicast or locally-administered bit set - the standard IEEE 802
// signal that an address wasn't burned into hardware by a registered
// vendor, most commonly because it's a privacy-randomized client or
// peripheral address (Wi-Fi randomized probe/association addresses, BLE
// random addresses) rather than a stable infrastructure BSSID. RFScout's
// own firmware uses this same bit to decide when vendor/OUI attribution
// doesn't apply (see WIFI_BLE.md); this reuses it to decide when a
// position estimate doesn't apply either; such an address can belong to
// a different physical device each time it's seen, so a BSSID's
// evidence accumulating under it would be meaningless, not just noisy.
// A malformed address is treated as "not stable" (excluded), since
// there's nothing trustworthy to plot either way.
func isLikelyRandomMAC(mac string) bool {
	firstOctet, _, found := strings.Cut(mac, ":")
	if !found || len(firstOctet) != 2 {
		return true
	}
	b, err := strconv.ParseUint(firstOctet, 16, 8)
	if err != nil {
		return true
	}
	const multicastBit, locallyAdministeredBit = 0x01, 0x02
	return b&(multicastBit|locallyAdministeredBit) != 0
}

// isStaticRandomBLE reports a BLE static random address (top two bits set):
// unlike a resolvable or non-resolvable private address, or a randomized
// Wi-Fi address, it stays fixed for at least a power cycle, so a position
// estimate for it is meaningful. Item trackers separated from their owner
// typically use one.
func isStaticRandomBLE(q queryer, mac string) bool {
	first, _, found := strings.Cut(mac, ":")
	if !found {
		return false
	}
	b, err := strconv.ParseUint(first, 16, 8)
	if err != nil || b&0xC0 != 0xC0 {
		return false
	}
	var one int
	err = q.QueryRow(`SELECT 1 FROM records WHERE bssid = ? AND raw LIKE '%"address_type":"random%' LIMIT 1`, mac).Scan(&one)
	return err == nil
}

func (s *Store) withTx(fn func(tx *sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}
