package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netsurf916/RFScoutWeb/internal/store"
)

func newTestServer(t *testing.T) (*http.ServeMux, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.CreateOrUpdateAdminUser("admin", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.EnrollDevice("dev1", "aaaaaaaaaaaaaaaaaaaa", "nick", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(s, t.TempDir()).Register(mux, "/rfscout")
	return mux, s
}

func approveRequest(fetchSite string) *http.Request {
	body := url.Values{"device_id": {"dev1"}}.Encode()
	r := httptest.NewRequest("POST", "https://example.org/rfscout/admin/approve", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("admin", "secret")
	if fetchSite != "" {
		r.Header.Set("Sec-Fetch-Site", fetchSite)
	}
	return r
}

func deviceStatus(t *testing.T, s *store.Store) string {
	t.Helper()
	devices, err := s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	return devices[0].Status
}

func TestApproveRejectsCrossSiteRequests(t *testing.T) {
	mux, s := newTestServer(t)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, approveRequest("cross-site"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site approve: got %d, want 403", w.Code)
	}
	if got := deviceStatus(t, s); got != store.StatusPending {
		t.Fatalf("device was approved by a cross-site request: %s", got)
	}

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, approveRequest("same-origin"))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("same-origin approve: got %d, want 303", w.Code)
	}
	if got := deviceStatus(t, s); got != store.StatusApproved {
		t.Fatalf("device not approved: %s", got)
	}
}

func TestAdminRequiresAuth(t *testing.T) {
	mux, _ := newTestServer(t)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/rfscout/admin/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", w.Code)
	}
}

func TestListShowsFingerprintWithNonceCSP(t *testing.T) {
	mux, _ := newTestServer(t)
	r := httptest.NewRequest("GET", "/rfscout/admin/", nil)
	r.SetBasicAuth("admin", "secret")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, store.TokenFingerprint("aaaaaaaaaaaaaaaaaaaa")) {
		t.Error("token fingerprint missing from admin page")
	}
	csp := w.Header().Get("Content-Security-Policy")
	i := strings.Index(csp, "'nonce-")
	if i < 0 {
		t.Fatalf("CSP has no nonce: %q", csp)
	}
	nonce := strings.TrimSuffix(strings.SplitN(csp[i+len("'nonce-"):], "'", 2)[0], "'")
	if !strings.Contains(body, `nonce="`+nonce+`"`) {
		t.Error("page script does not carry the CSP nonce")
	}
	if strings.Contains(body, "onsubmit=") {
		t.Error("inline event handlers would be blocked by the CSP")
	}
}

func TestRemovePending(t *testing.T) {
	mux, s := newTestServer(t)
	body := url.Values{"device_id": {"dev1"}}.Encode()
	r := httptest.NewRequest("POST", "/rfscout/admin/remove", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.SetBasicAuth("admin", "secret")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("got %d: %s", w.Code, w.Body)
	}
	devices, err := s.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 0 {
		t.Fatalf("pending device not removed: %+v", devices)
	}
}
