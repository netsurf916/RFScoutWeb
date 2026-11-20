package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientIPIgnoresHeadersFromUntrustedPeers(t *testing.T) {
	ips, err := NewClientIPResolver([]string{"10.0.0.5"}, "X-Real-IP")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.9:4000"
	r.Header.Set("X-Real-IP", "203.0.113.1")
	if got := ips.ClientIP(r); got != "192.0.2.9" {
		t.Fatalf("untrusted peer: got %q, want peer address", got)
	}

	r.RemoteAddr = "10.0.0.5:4000"
	if got := ips.ClientIP(r); got != "203.0.113.1" {
		t.Fatalf("trusted peer: got %q, want header address", got)
	}
}

func TestClientIPUsesRightmostForwardedFor(t *testing.T) {
	ips, err := NewClientIPResolver([]string{"10.0.0.0/8"}, "X-Forwarded-For")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.1.2.3:4000"
	r.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.1")
	if got := ips.ClientIP(r); got != "203.0.113.1" {
		t.Fatalf("got %q, want rightmost entry", got)
	}
	r.Header.Set("X-Forwarded-For", "garbage")
	if got := ips.ClientIP(r); got != "10.1.2.3" {
		t.Fatalf("unparsable header: got %q, want peer", got)
	}
}

func TestClientIPRejectsUnknownHeader(t *testing.T) {
	if _, err := NewClientIPResolver(nil, "X-Client"); err == nil {
		t.Fatal("expected error for unsupported header")
	}
	if _, err := NewClientIPResolver([]string{"not-an-ip"}, ""); err == nil {
		t.Fatal("expected error for bad proxy address")
	}
}

func TestNilResolverUsesPeer(t *testing.T) {
	var ips *ClientIPResolver
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[::ffff:192.0.2.1]:80"
	if got := ips.ClientIP(r); got != "192.0.2.1" {
		t.Fatalf("got %q", got)
	}
}

func TestLimiterWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(2, time.Minute)
	l.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("event %d should be allowed", i)
		}
	}
	if ok, retry := l.Allow("a"); ok || retry <= 0 {
		t.Fatalf("third event should be refused with a retry delay, got ok=%v retry=%v", ok, retry)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("other keys are independent")
	}
	now = now.Add(time.Minute)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("window should have reset")
	}
}

type fakeChecker struct{ calls int }

func (f *fakeChecker) AuthenticateAdmin(u, p string) bool {
	f.calls++
	return u == "admin" && p == "secret"
}

func TestBasicAuthLimitsFailures(t *testing.T) {
	checker := &fakeChecker{}
	auth := &BasicAuth{Checker: checker, Failures: NewLimiter(3, time.Hour), Realm: "test"}
	h := auth.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	do := func(user, pass string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.0.2.1:1"
		if user != "" {
			r.SetBasicAuth(user, pass)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	if code := do("", ""); code != http.StatusUnauthorized {
		t.Fatalf("no credentials: got %d", code)
	}
	if code := do("admin", "secret"); code != http.StatusOK {
		t.Fatalf("good credentials: got %d", code)
	}
	for i := 0; i < 3; i++ {
		if code := do("admin", "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("bad credentials %d: got %d", i, code)
		}
	}
	calls := checker.calls
	if code := do("admin", "secret"); code != http.StatusTooManyRequests {
		t.Fatalf("after limit: got %d, want 429", code)
	}
	if checker.calls != calls {
		t.Fatal("a blocked client must not reach the password check")
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	for _, name := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"} {
		if w.Header().Get(name) == "" {
			t.Errorf("missing %s", name)
		}
	}
}
