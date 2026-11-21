package web

import (
	"sync"
	"time"
)

// maxTrackedKeys bounds limiter memory. If an attacker cycles through
// more source addresses than this within one window, the oldest entries
// are dropped; that only ever errs toward allowing a request, never
// toward unbounded growth.
const maxTrackedKeys = 10000

// Limiter counts events per key (normally a client address) in fixed
// windows and reports when a key has used up its allowance.
type Limiter struct {
	max    int
	window time.Duration
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*limiterEntry
}

type limiterEntry struct {
	start time.Time
	count int
}

// NewLimiter allows at most max events per key in each window.
func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, now: time.Now, entries: map[string]*limiterEntry{}}
}

// Blocked reports whether key has exhausted its allowance in the current
// window, and if so how long until it resets. It does not count an event.
func (l *Limiter) Blocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.current(key, false)
	if e == nil || e.count < l.max {
		return false, 0
	}
	return true, e.start.Add(l.window).Sub(l.now())
}

// Record counts one event for key.
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.current(key, true).count++
}

// Allow counts one event for key and reports whether it was within the
// allowance (and, if not, how long until the window resets).
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.current(key, true)
	if e.count >= l.max {
		return false, e.start.Add(l.window).Sub(l.now())
	}
	e.count++
	return true, 0
}

// Reserve atomically counts one attempt for key before the caller runs an
// expensive check, so concurrent attempts cannot all pass a Blocked check
// before any of them is recorded. It reports false (and how long until the
// window resets) when the allowance is used up. Call refund once the
// attempt turns out not to be a failure; refunding after the window has
// rolled over is a no-op.
func (l *Limiter) Reserve(key string) (ok bool, retry time.Duration, refund func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.current(key, true)
	if e.count >= l.max {
		return false, e.start.Add(l.window).Sub(l.now()), func() {}
	}
	e.count++
	start := e.start
	var once sync.Once
	return true, 0, func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if cur, found := l.entries[key]; found && cur.start.Equal(start) && cur.count > 0 {
				cur.count--
			}
		})
	}
}

// current returns key's entry for the active window, resetting an expired
// one. With create=false it returns nil rather than adding an entry.
func (l *Limiter) current(key string, create bool) *limiterEntry {
	now := l.now()
	e, ok := l.entries[key]
	if ok && now.Sub(e.start) >= l.window {
		delete(l.entries, key)
		ok = false
	}
	if ok {
		return e
	}
	if !create {
		return nil
	}
	if len(l.entries) >= maxTrackedKeys {
		l.prune(now)
	}
	e = &limiterEntry{start: now}
	l.entries[key] = e
	return e
}

// prune drops expired entries and, if that is not enough, the oldest one.
func (l *Limiter) prune(now time.Time) {
	var oldestKey string
	var oldest time.Time
	for k, e := range l.entries {
		if now.Sub(e.start) >= l.window {
			delete(l.entries, k)
			continue
		}
		if oldestKey == "" || e.start.Before(oldest) {
			oldestKey, oldest = k, e.start
		}
	}
	if len(l.entries) >= maxTrackedKeys && oldestKey != "" {
		delete(l.entries, oldestKey)
	}
}
