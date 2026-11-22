package ingest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/store"
	"github.com/netsurf916/RFScoutWeb/internal/web"
)

func newTestHandler(t *testing.T) (*Handler, *http.ServeMux) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	h := New(s, t.TempDir())
	mux := http.NewServeMux()
	h.Register(mux, "")
	return h, mux
}

func enroll(mux *http.ServeMux, token string) *httptest.ResponseRecorder {
	body := `{"device_id":"dev1","token":"` + token + `","nickname":"n"}`
	r := httptest.NewRequest("POST", "/enroll", strings.NewReader(body))
	r.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestEnrollConflictOnDifferentPendingToken(t *testing.T) {
	_, mux := newTestHandler(t)
	if w := enroll(mux, "aaaaaaaaaaaaaaaaaaaa"); w.Code != http.StatusOK {
		t.Fatalf("first enroll: %d %s", w.Code, w.Body)
	}
	if w := enroll(mux, "bbbbbbbbbbbbbbbbbbbb"); w.Code != http.StatusConflict {
		t.Fatalf("token swap: got %d, want 409", w.Code)
	}
	if w := enroll(mux, "aaaaaaaaaaaaaaaaaaaa"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"pending"`) {
		t.Fatalf("same token re-knock: %d %s", w.Code, w.Body)
	}
}

func TestEnrollRateLimited(t *testing.T) {
	h, mux := newTestHandler(t)
	h.EnrollLimiter = web.NewLimiter(2, time.Hour)
	enroll(mux, "aaaaaaaaaaaaaaaaaaaa")
	enroll(mux, "aaaaaaaaaaaaaaaaaaaa")
	w := enroll(mux, "aaaaaaaaaaaaaaaaaaaa")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("got %d (Retry-After %q), want 429", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestRecordsNeedNoUserCredentials(t *testing.T) {
	h, mux := newTestHandler(t)
	const token = "aaaaaaaaaaaaaaaaaaaa"
	enroll(mux, token)
	if err := h.Store.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	body := `{"schema":3,"records":[{"seq":1,"type":"t","bssid":"00:11:22:33:44:55"}]}`
	r := httptest.NewRequest("POST", "/v1/records", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("bearer-only upload: got %d %s", w.Code, w.Body)
	}
}

func TestBadBearerTokensRateLimited(t *testing.T) {
	h, mux := newTestHandler(t)
	h.TokenFailures = web.NewLimiter(2, time.Hour)
	var code int
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("POST", "/v1/records", strings.NewReader(`{}`))
		r.RemoteAddr = "192.0.2.1:1"
		r.Header.Set("Authorization", "Bearer guessguessguessguess")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		code = w.Code
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429 after repeated bad tokens", code)
	}
}

func TestSanitizeFilename(t *testing.T) {
	if got := sanitizeFilename("cap\r\n\x00ture.pcapng"); got != "capture.pcapng" {
		t.Fatalf("got %q", got)
	}
	if got := sanitizeFilename(strings.Repeat("é", 200)); len(got) > maxFilenameLen || !strings.HasPrefix(got, "é") {
		t.Fatalf("not capped to valid UTF-8: len %d", len(got))
	}
}

func TestEnrollReturnsEnrollmentIDOnceApproved(t *testing.T) {
	h, mux := newTestHandler(t)
	const token = "aaaaaaaaaaaaaaaaaaaa"
	if w := enroll(mux, token); strings.Contains(w.Body.String(), "enrollment_id") {
		t.Fatalf("pending response leaked an enrollment ID: %s", w.Body)
	}
	if err := h.Store.ApproveDevice("dev1"); err != nil {
		t.Fatal(err)
	}
	var resp enrollResponse
	w := enroll(mux, token)
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Status != "approved" || len(resp.EnrollmentID) != 32 {
		t.Fatalf("approved response: %d %s", w.Code, w.Body)
	}
}
