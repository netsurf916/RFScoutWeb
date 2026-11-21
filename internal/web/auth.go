package web

import (
	"log"
	"math"
	"net/http"
	"strconv"
	"time"
)

// Credential checking is delegated so this package does not depend on
// the store.
type CredentialChecker interface {
	AuthenticateAdmin(username, password string) bool
}

// BasicAuth guards the human-facing pages (/admin/ and /map/) with HTTP
// Basic Auth against the accounts managed by `rfscoutweb create-user`.
// Device-facing routes never go through it: devices authenticate with
// their own bearer token instead.
//
// Failed attempts are rate limited per client address. Each check runs
// bcrypt, so without a limit an attacker could both guess passwords
// without bound and keep the CPU busy doing it.
type BasicAuth struct {
	Checker  CredentialChecker
	IPs      *ClientIPResolver
	Failures *Limiter
	// Realm is shared by every protected route so a browser that has
	// logged into one reuses the same credentials for the other.
	Realm string
}

// DefaultAuthFailureLimiter allows 10 failed logins per client address
// per 15 minutes.
func DefaultAuthFailureLimiter() *Limiter {
	return NewLimiter(10, 15*time.Minute)
}

// Wrap returns next guarded by Basic Auth.
func (a *BasicAuth) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := a.IPs.ClientIP(r)
		if blocked, retry := a.Failures.Blocked(ip); blocked {
			TooManyRequests(w, retry)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+a.Realm+`", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Count the attempt before the bcrypt check, so a concurrent burst
		// cannot run more checks than the allowance; a success refunds it.
		allowed, retry, refund := a.Failures.Reserve(ip)
		if !allowed {
			TooManyRequests(w, retry)
			return
		}
		if !a.Checker.AuthenticateAdmin(user, pass) {
			log.Printf("auth failure: user=%q ip=%s path=%q", user, ip, r.URL.Path)
			w.Header().Set("WWW-Authenticate", `Basic realm="`+a.Realm+`", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		refund()
		// Authenticated pages and their data must never be cached by a
		// shared cache (or left in the browser cache after logout).
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// WrapFunc is Wrap for a HandlerFunc.
func (a *BasicAuth) WrapFunc(next http.HandlerFunc) http.HandlerFunc {
	return a.Wrap(next).ServeHTTP
}

// TooManyRequests writes a 429 with a Retry-After header.
func TooManyRequests(w http.ResponseWriter, retry time.Duration) {
	secs := int(math.Ceil(retry.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	http.Error(w, "too many requests", http.StatusTooManyRequests)
}
