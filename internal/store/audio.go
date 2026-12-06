package store

import (
	"database/sql"
	"regexp"
	"strconv"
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
	rows, err := s.rd.Query(`SELECT hash, device_id, COALESCE(filename, ''), size_bytes, uploaded_at,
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
	err := s.rd.QueryRow(`SELECT count(*) FROM audio_imports WHERE hash = ?`, hash).Scan(&n)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return n > 0, err
}

// recordingName matches Recorder's "20261122-123459-0600.wav": the local
// start time and its UTC offset, then "-NN" when two takes share a second.
// Names from firmware before the offset was added cannot be placed in time.
var recordingName = regexp.MustCompile(`^(\d{8}-\d{6})([+-])(\d{2})(\d{2})(?:-\d+)?\.wav$`)

// RecordingStartUTC returns when a recording started, from its name.
func RecordingStartUTC(name string) (int64, bool) {
	m := recordingName.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	local, err := time.Parse("20060102-150405", m[1])
	if err != nil {
		return 0, false
	}
	h, _ := strconv.Atoi(m[3])
	min, _ := strconv.Atoi(m[4])
	offset := int64(h*3600 + min*60)
	if m[2] == "-" {
		offset = -offset
	}
	return local.Unix() - offset, true
}

// RecordingPlace says where a recording was made, from the uploading
// device's GPS breadcrumbs: those taken during it (±1 minute) give its
// path, and its place is the one nearest its start. Without any in that
// window, the nearest breadcrumb within 5 minutes stands in, marked
// approximate. Breadcrumbs exist only while GPS has a fix and the device
// keeps them.
type RecordingPlace struct {
	StartUTC    int64        `json:"start_utc"`
	Lat         float64      `json:"lat"`
	Lon         float64      `json:"lon"`
	Path        [][3]float64 `json:"path,omitempty"` // lat, lon, utc
	Approximate bool         `json:"approximate,omitempty"`
	GapS        int64        `json:"gap_s,omitempty"` // approximate: seconds to the breadcrumb used
}

const (
	placeSlackS  = 60
	placeNearbyS = 300
)

// PlaceRecording finds where a recording was made, or nil when its name
// carries no time or no breadcrumb is near it.
func (s *Store) PlaceRecording(deviceID, filename string, durationMs int64) (*RecordingPlace, int64, error) {
	start, ok := RecordingStartUTC(filename)
	if !ok {
		return nil, 0, nil
	}
	end := start + (durationMs+999)/1000
	rows, err := s.rd.Query(`SELECT utc, lat, lon FROM breadcrumbs WHERE device_id = ? AND utc BETWEEN ? AND ? ORDER BY utc`,
		deviceID, start-placeNearbyS, end+placeNearbyS)
	if err != nil {
		return nil, start, err
	}
	defer rows.Close()
	var during, nearby [][3]float64
	for rows.Next() {
		var utc int64
		var lat, lon float64
		if err := rows.Scan(&utc, &lat, &lon); err != nil {
			return nil, start, err
		}
		p := [3]float64{lat, lon, float64(utc)}
		if utc >= start-placeSlackS && utc <= end+placeSlackS {
			during = append(during, p)
		}
		nearby = append(nearby, p)
	}
	if err := rows.Err(); err != nil {
		return nil, start, err
	}
	candidates, approximate := during, false
	if len(candidates) == 0 {
		candidates, approximate = nearby, true
	}
	if len(candidates) == 0 {
		return nil, start, nil
	}
	gap := func(p [3]float64) int64 {
		t := int64(p[2])
		switch {
		case t < start:
			return start - t
		case t > end:
			return t - end
		}
		return 0
	}
	best := candidates[0]
	for _, p := range candidates[1:] {
		if d, b := absInt(int64(p[2])-start), absInt(int64(best[2])-start); d < b {
			best = p
		}
	}
	place := &RecordingPlace{StartUTC: start, Lat: best[0], Lon: best[1], Approximate: approximate}
	if approximate {
		place.GapS = gap(best)
	} else if len(during) > 1 {
		place.Path = during
	}
	return place, start, nil
}

func absInt(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
