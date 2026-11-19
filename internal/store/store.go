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
	"math"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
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
// already on file. It returns how many were newly inserted.
func (s *Store) InsertRecords(deviceID string, recs []Record) (inserted int, err error) {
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
			}
		}
		return nil
	})
	return inserted, err
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// BSSIDPoint summarizes everything known about one BSSID for the map.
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
}

// BSSIDSummary aggregates all geotagged records by BSSID into one plotted
// point each: the center of the receiver's observed lat/lon bounding box
// (matching the estimation RFScout's own firmware already uses for
// Hotspots/WiFi-BLE history), with a radius describing that box's size.
// This is where the receiver heard the BSSID, not a verified transmitter
// position.
func (s *Store) BSSIDSummary() ([]BSSIDPoint, error) {
	rows, err := s.db.Query(`
		SELECT r.bssid,
		       MIN(r.lat), MAX(r.lat), MIN(r.lon), MAX(r.lon),
		       COUNT(*), MAX(r.rssi), MAX(r.received_at),
		       (SELECT r2.ssid FROM records r2
		          WHERE r2.bssid = r.bssid AND r2.ssid IS NOT NULL
		          ORDER BY r2.received_at DESC LIMIT 1),
		       (SELECT r2.classification FROM records r2
		          WHERE r2.bssid = r.bssid AND r2.classification IS NOT NULL
		          ORDER BY r2.received_at DESC LIMIT 1)
		FROM records r
		WHERE r.bssid IS NOT NULL AND r.lat IS NOT NULL AND r.lon IS NOT NULL
		GROUP BY r.bssid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BSSIDPoint
	for rows.Next() {
		var p BSSIDPoint
		var minLat, maxLat, minLon, maxLon float64
		var lastSeen int64
		var ssid, classification sql.NullString
		if err := rows.Scan(&p.BSSID, &minLat, &maxLat, &minLon, &maxLon,
			&p.Observations, &p.BestRSSI, &lastSeen, &ssid, &classification); err != nil {
			return nil, err
		}
		p.SSID = ssid.String
		p.Classification = classification.String
		p.LastSeen = time.Unix(lastSeen, 0)
		p.CenterLat = (minLat + maxLat) / 2
		p.CenterLon = (minLon + maxLon) / 2
		p.RadiusMeters = haversineMeters(minLat, minLon, maxLat, maxLon) / 2
		out = append(out, p)
	}
	return out, rows.Err()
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

// haversineMeters returns the great-circle distance between two points in
// meters.
func haversineMeters(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusM = 6371000.0
	toRad := func(d float64) float64 { return d * math.Pi / 180 }
	dLat := toRad(lat2 - lat1)
	dLon := toRad(lon2 - lon1)
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(toRad(lat1))*math.Cos(toRad(lat2))*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return earthRadiusM * c
}
