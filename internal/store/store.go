// Package store is the SQLite-backed persistence layer for devices and
// ingested records.
package store

import (
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"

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
type Store struct {
	db *sql.DB
}

// Open opens (creating if necessary) the SQLite database at path and
// applies the schema.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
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

	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Device is a device's enrollment record (never includes the raw token).
type Device struct {
	DeviceID   string
	Nickname   string
	Status     string
	CreatedAt  time.Time
	ApprovedAt *time.Time
}

// EnrollDevice handles a device's enrollment "knock". It returns the
// device's resulting status. A first-time device_id is recorded as
// pending; a device that knocks again while still pending may update its
// token/nickname (it has not been trusted yet). An approved or revoked
// device's stored token is never silently replaced by a later knock.
func (s *Store) EnrollDevice(deviceID, token, nickname string) (status string, err error) {
	now := time.Now().Unix()
	tokenHash := hashToken(token)

	err = s.withTx(func(tx *sql.Tx) error {
		var existingStatus string
		err := tx.QueryRow(`SELECT status FROM devices WHERE device_id = ?`, deviceID).Scan(&existingStatus)
		switch {
		case err == sql.ErrNoRows:
			_, err = tx.Exec(
				`INSERT INTO devices (device_id, token_hash, nickname, status, created_at) VALUES (?, ?, ?, ?, ?)`,
				deviceID, tokenHash, nickname, StatusPending, now,
			)
			status = StatusPending
			return err
		case err != nil:
			return err
		case existingStatus == StatusPending:
			_, err = tx.Exec(
				`UPDATE devices SET token_hash = ?, nickname = ? WHERE device_id = ?`,
				tokenHash, nickname, deviceID,
			)
			status = StatusPending
			return err
		default:
			// approved or revoked: leave the stored token alone.
			status = existingStatus
			return nil
		}
	})
	return status, err
}

// ApproveDevice marks a pending device approved. It is a no-op if the
// device is already approved, and refuses a revoked device.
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
		_, err := tx.Exec(`UPDATE devices SET status = ?, approved_at = ? WHERE device_id = ?`,
			StatusApproved, time.Now().Unix(), deviceID)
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
	rows, err := s.db.Query(`SELECT device_id, nickname, status, created_at, approved_at FROM devices ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Device
	for rows.Next() {
		var d Device
		var createdAt int64
		var approvedAt sql.NullInt64
		if err := rows.Scan(&d.DeviceID, &d.Nickname, &d.Status, &createdAt, &approvedAt); err != nil {
			return nil, err
		}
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
func (s *Store) AuthenticateAdmin(username, password string) bool {
	var hash string
	if err := s.db.QueryRow(`SELECT password_hash FROM admin_users WHERE username = ?`, username).Scan(&hash); err != nil {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// Record is one ingested detection/location record, mirroring RFScout's
// on-device JSONL envelope (type/utc/lat/lon) plus the fields the map
// needs. Seq is the device's own per-record sequence number, used as an
// idempotency key so a retried batch never double-inserts.
type Record struct {
	Seq            int64           `json:"seq"`
	Type           string          `json:"type,omitempty"`
	UTC            *int64          `json:"utc,omitempty"`
	Lat            *float64        `json:"lat,omitempty"`
	Lon            *float64        `json:"lon,omitempty"`
	BSSID          string          `json:"bssid,omitempty"`
	SSID           string          `json:"ssid,omitempty"`
	RSSI           *int            `json:"rssi,omitempty"`
	Classification string          `json:"classification,omitempty"`
	Raw            json.RawMessage `json:"raw,omitempty"`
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
			INSERT INTO records (device_id, seq, received_at, type, utc, lat, lon, bssid, ssid, rssi, classification, raw)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, seq) DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		now := time.Now().Unix()
		for _, r := range recs {
			var rawText any
			if len(r.Raw) > 0 {
				rawText = string(r.Raw)
			}
			res, err := stmt.Exec(deviceID, r.Seq, now, nullableString(r.Type), r.UTC, r.Lat, r.Lon,
				nullableString(r.BSSID), nullableString(r.SSID), r.RSSI, nullableString(r.Classification), rawText)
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
		if err := s.RecomputeEstimateForBSSID(bssid); err != nil {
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
	RadiusMeters   float64
	Method         string
}

// BSSIDSummary returns every BSSID's current position estimate.
func (s *Store) BSSIDSummary() ([]BSSIDPoint, error) {
	rows, err := s.db.Query(`
		SELECT bssid, center_lat, center_lon, radius_meters, method,
		       observations, best_rssi, ssid, classification, last_seen
		FROM bssid_estimates`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BSSIDPoint
	for rows.Next() {
		var p BSSIDPoint
		var lastSeen int64
		var ssid, classification sql.NullString
		if err := rows.Scan(&p.BSSID, &p.CenterLat, &p.CenterLon, &p.RadiusMeters, &p.Method,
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
	if isLikelyRandomMAC(bssid) {
		_, err := s.db.Exec(`DELETE FROM bssid_estimates WHERE bssid = ?`, bssid)
		return err
	}

	rows, err := s.db.Query(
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
	err = s.db.QueryRow(`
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
		INSERT INTO bssid_estimates (bssid, center_lat, center_lon, radius_meters, method, observations, best_rssi, ssid, classification, last_seen, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(bssid) DO UPDATE SET
			center_lat = excluded.center_lat, center_lon = excluded.center_lon,
			radius_meters = excluded.radius_meters, method = excluded.method,
			observations = excluded.observations, best_rssi = excluded.best_rssi,
			ssid = excluded.ssid, classification = excluded.classification,
			last_seen = excluded.last_seen, updated_at = excluded.updated_at`,
		bssid, est.Lat, est.Lon, est.RadiusMeters, est.Method, observations, bestRSSI, ssid, classification, lastSeen, time.Now().Unix())
	return err
}

// RecomputeAllEstimates recomputes every BSSID's estimate from scratch.
// Used by `rfscoutweb recompute-estimates` to backfill bssid_estimates
// for records that were ingested before this table existed, or after
// changing the estimation algorithm itself. It returns how many BSSIDs
// were processed.
func (s *Store) RecomputeAllEstimates() (int, error) {
	rows, err := s.db.Query(`SELECT DISTINCT bssid FROM records WHERE bssid IS NOT NULL AND lat IS NOT NULL AND lon IS NOT NULL`)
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
	return len(bssids), nil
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
	rows, err := s.db.Query(`SELECT hash, device_id, filename, size_bytes, uploaded_at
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
		if err := rows.Scan(&p.Hash, &p.DeviceID, &filename, &p.SizeBytes, &uploadedAt); err != nil {
			return nil, err
		}
		p.Filename = filename.String
		p.UploadedAt = time.Unix(uploadedAt, 0)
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
