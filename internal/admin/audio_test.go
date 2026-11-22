package admin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netsurf916/RFScoutWeb/internal/ingest"
	"github.com/netsurf916/RFScoutWeb/internal/store"
)

func TestAudioListedOnlyToAdmins(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateOrUpdateAdminUser("admin", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.EnrollDevice("dev1", "aaaaaaaaaaaaaaaaaaaa", "", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	archive := t.TempDir()
	mux := http.NewServeMux()
	New(s, archive).Register(mux, "")

	hash := strings.Repeat("ab", 32)
	if err := os.MkdirAll(ingest.AudioDir(archive), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ingest.AudioDir(archive), hash+".wav"), []byte("RIFF....WAVE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAudioImport(store.AudioImport{Hash: hash, DeviceID: "dev1", Filename: "20261122-171006.wav", SizeBytes: 12,
		WAV: store.WAVInfo{Format: 1, Channels: 1, SampleRate: 48000, Bits: 16, DurationMs: 61000}}); err != nil {
		t.Fatal(err)
	}

	get := func(path string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://example.org/admin/"+path, nil)
		if auth {
			r.SetBasicAuth("admin", "secret")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"audio", "audio/" + hash} {
		if w := get(path, false); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without credentials: %d", path, w.Code)
		}
	}
	w := get("audio", true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "20261122-171006.wav") || !strings.Contains(w.Body.String(), "1:01") ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "media-src 'self'") {
		t.Fatalf("page: %d %s", w.Code, w.Header())
	}
	w = get("audio/"+hash, true)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "audio/wav" || w.Body.String() != "RIFF....WAVE" {
		t.Fatalf("file: %d %s", w.Code, w.Header())
	}
	if w := get("audio/"+strings.Repeat("cd", 32), true); w.Code != http.StatusNotFound {
		t.Fatalf("unknown recording: %d", w.Code)
	}
}
