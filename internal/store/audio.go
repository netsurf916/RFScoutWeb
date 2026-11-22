package store

import (
	"database/sql"
	"time"
)

// WAVInfo is what a recording's header says about it.
type WAVInfo struct {
	Format     int   `json:"format"`
	Channels   int   `json:"channels"`
	SampleRate int   `json:"sample_rate"`
	Bits       int   `json:"bits"`
	DurationMs int64 `json:"duration_ms"`
}

// AudioImport is one archived Recorder upload.
type AudioImport struct {
	Hash       string
	DeviceID   string
	Filename   string
	SizeBytes  int64
	UploadedAt time.Time
	WAV        WAVInfo
	Error      string
}

// SaveAudioImport records an archived recording; a repeat upload of the
// same bytes only refreshes its row.
func (s *Store) SaveAudioImport(a AudioImport) error {
	_, err := s.db.Exec(`INSERT INTO audio_imports (hash, device_id, filename, size_bytes, uploaded_at, format, channels, sample_rate, bits, duration_ms, wav_error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(hash) DO UPDATE SET device_id = excluded.device_id, filename = excluded.filename, uploaded_at = excluded.uploaded_at`,
		a.Hash, a.DeviceID, nullableString(a.Filename), a.SizeBytes, time.Now().Unix(),
		a.WAV.Format, a.WAV.Channels, a.WAV.SampleRate, a.WAV.Bits, a.WAV.DurationMs, nullableString(a.Error))
	return err
}

// ListAudioImports returns every archived recording, newest name first
// (Recorder names takes by their local start time).
func (s *Store) ListAudioImports() ([]AudioImport, error) {
	rows, err := s.db.Query(`SELECT hash, device_id, COALESCE(filename, ''), size_bytes, uploaded_at,
		COALESCE(format, 0), COALESCE(channels, 0), COALESCE(sample_rate, 0), COALESCE(bits, 0), COALESCE(duration_ms, 0), COALESCE(wav_error, '')
		FROM audio_imports ORDER BY filename DESC, uploaded_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AudioImport
	for rows.Next() {
		var a AudioImport
		var at int64
		if err := rows.Scan(&a.Hash, &a.DeviceID, &a.Filename, &a.SizeBytes, &at,
			&a.WAV.Format, &a.WAV.Channels, &a.WAV.SampleRate, &a.WAV.Bits, &a.WAV.DurationMs, &a.Error); err != nil {
			return nil, err
		}
		a.UploadedAt = time.Unix(at, 0)
		out = append(out, a)
	}
	return out, rows.Err()
}

// AudioExists reports whether hash names an archived recording.
func (s *Store) AudioExists(hash string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM audio_imports WHERE hash = ?`, hash).Scan(&n)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return n > 0, err
}
