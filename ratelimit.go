package goauth

import (
	"context"
	"sync"
	"time"
)

// Limit allows Requests per Window for one key.
type Limit struct {
	Requests int
	Window   time.Duration
}

// Decision is the outcome of RateLimiter.Allow.
type Decision struct {
	Allowed bool
	// RetryAfter is how long until the key's window ends. Set when the
	// request is denied.
	RetryAfter time.Duration
}

// RateLimiter counts requests per key in fixed windows. A key's window
// starts at its first request and lasts limit.Window; every call counts,
// denied ones included. Implementations must be safe for concurrent use.
type RateLimiter interface {
	Allow(ctx context.Context, key string, limit Limit) (Decision, error)
}

// sweepInterval bounds how often the memory limiter scans for expired keys.
const sweepInterval = time.Minute

type memoryWindow struct {
	count int
	ends  time.Time
}

// memoryRateLimiter keeps its windows in a map. Expired windows are
// removed at most once per sweepInterval, so memory is bounded by the keys
// seen in the last window plus sweepInterval.
type memoryRateLimiter struct {
	now       func() time.Time
	mu        sync.Mutex
	windows   map[string]memoryWindow
	nextSweep time.Time
}

// NewMemoryRateLimiter returns a RateLimiter that keeps its counts in
// process memory. Limits are therefore per process: with several
// instances behind a load balancer, use a shared limiter such as Redis.
// It is the default when Config.RateLimiter is nil.
func NewMemoryRateLimiter() RateLimiter {
	return newMemoryRateLimiter(time.Now)
}

func newMemoryRateLimiter(now func() time.Time) *memoryRateLimiter {
	return &memoryRateLimiter{now: now, windows: make(map[string]memoryWindow)}
}

// Allow implements RateLimiter.
func (m *memoryRateLimiter) Allow(_ context.Context, key string, limit Limit) (Decision, error) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !now.Before(m.nextSweep) {
		for k, w := range m.windows {
			if !now.Before(w.ends) {
				delete(m.windows, k)
			}
		}
		m.nextSweep = now.Add(sweepInterval)
	}

	w, ok := m.windows[key]
	if !ok || !now.Before(w.ends) {
		w = memoryWindow{ends: now.Add(limit.Window)}
	}
	w.count++
	m.windows[key] = w
	if w.count > limit.Requests {
		return Decision{RetryAfter: w.ends.Sub(now)}, nil
	}
	return Decision{Allowed: true}, nil
}
