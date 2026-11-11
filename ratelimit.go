package goauth

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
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

// maxMemoryRateLimitKeys caps the windows the memory limiter holds (a few
// tens of MB), since clients choose the keys: every email and IPv6 /64
// they send creates one.
const maxMemoryRateLimitKeys = 100_000

// errRateLimiterFull is returned, with an allowing Decision, by the memory
// limiter for a new key while it holds maxMemoryRateLimitKeys windows.
var errRateLimiterFull = errors.New("goauth: memory rate limiter full, request allowed uncounted")

type memoryWindow struct {
	count int
	ends  time.Time
}

// memoryRateLimiter keeps its windows in a map. Expired windows are
// removed at most once per sweepInterval, and at most maxKeys are held.
type memoryRateLimiter struct {
	now       func() time.Time
	maxKeys   int
	mu        sync.Mutex
	windows   map[string]memoryWindow
	nextSweep time.Time
}

// NewMemoryRateLimiter returns a RateLimiter that keeps its counts in
// process memory. Limits are therefore per process: with several
// instances behind a load balancer, use a shared limiter such as Redis.
// It holds at most 100,000 keys; while full, a new key is allowed without
// being counted and Allow returns that Decision with a non-nil error.
// It is the default when Config.RateLimiter is nil.
func NewMemoryRateLimiter() RateLimiter {
	return newMemoryRateLimiter(time.Now)
}

func newMemoryRateLimiter(now func() time.Time) *memoryRateLimiter {
	return &memoryRateLimiter{now: now, maxKeys: maxMemoryRateLimitKeys, windows: make(map[string]memoryWindow)}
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
	if !ok && len(m.windows) >= m.maxKeys {
		return Decision{Allowed: true}, errRateLimiterFull
	}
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

// RateLimits sets the limit of each endpoint and key. A zero Limit uses
// the default below; Requests -1 turns that limit off.
type RateLimits struct {
	LoginPerIP    Limit // default 14 per minute
	LoginPerEmail Limit // default 7 per 15 minutes
	RegisterPerIP Limit // default 3 per hour
	RefreshPerIP  Limit // default 42 per minute
	// EmailLinkPerIP and EmailLinkPerEmail limit requests for password
	// reset and magic-link emails, both flows together.
	EmailLinkPerIP    Limit // default 10 per hour
	EmailLinkPerEmail Limit // default 3 per hour
	// TokenUsePerIP limits /password/reset and /magic-link/verify.
	TokenUsePerIP Limit // default 14 per minute
	// OAuthPerIP limits the OAuth start, link, callback and exchange
	// endpoints together.
	OAuthPerIP Limit // default 14 per minute
	// PasskeyPerIP limits every /passkeys endpoint together.
	PasskeyPerIP Limit // default 14 per minute
}

// Default limits, used for zero fields of RateLimits.
var (
	DefaultLoginPerIP    = Limit{Requests: 14, Window: time.Minute}
	DefaultLoginPerEmail = Limit{Requests: 7, Window: 15 * time.Minute}
	DefaultRegisterPerIP = Limit{Requests: 3, Window: time.Hour}
	DefaultRefreshPerIP  = Limit{Requests: 42, Window: time.Minute}

	DefaultEmailLinkPerIP    = Limit{Requests: 10, Window: time.Hour}
	DefaultEmailLinkPerEmail = Limit{Requests: 3, Window: time.Hour}
	DefaultTokenUsePerIP     = Limit{Requests: 14, Window: time.Minute}
	DefaultOAuthPerIP        = Limit{Requests: 14, Window: time.Minute}
	DefaultPasskeyPerIP      = Limit{Requests: 14, Window: time.Minute}
)

func resolveRateLimits(l RateLimits) (RateLimits, error) {
	for _, f := range []struct {
		name string
		l    *Limit
		def  Limit
	}{
		{"LoginPerIP", &l.LoginPerIP, DefaultLoginPerIP},
		{"LoginPerEmail", &l.LoginPerEmail, DefaultLoginPerEmail},
		{"RegisterPerIP", &l.RegisterPerIP, DefaultRegisterPerIP},
		{"RefreshPerIP", &l.RefreshPerIP, DefaultRefreshPerIP},
		{"EmailLinkPerIP", &l.EmailLinkPerIP, DefaultEmailLinkPerIP},
		{"EmailLinkPerEmail", &l.EmailLinkPerEmail, DefaultEmailLinkPerEmail},
		{"TokenUsePerIP", &l.TokenUsePerIP, DefaultTokenUsePerIP},
		{"OAuthPerIP", &l.OAuthPerIP, DefaultOAuthPerIP},
		{"PasskeyPerIP", &l.PasskeyPerIP, DefaultPasskeyPerIP},
	} {
		switch {
		case *f.l == Limit{}:
			*f.l = f.def
		case f.l.Requests == -1:
		case f.l.Requests > 0 && f.l.Window >= time.Millisecond:
		default:
			// Shared limiters such as Redis count windows in milliseconds.
			return l, fmt.Errorf("%w: RateLimits.%s must be zero, have Requests -1, or positive Requests and a Window of at least 1ms",
				ErrInvalidConfig, f.name)
		}
	}
	return l, nil
}

// allow checks the key endpoint:kind:value against limit and, when the
// limit is exceeded, writes 429 with Retry-After and returns false.
func (a *Auth) allow(w http.ResponseWriter, r *http.Request, endpoint, kind, value string, limit Limit) bool {
	retryAfter, ok := a.checkLimit(r, endpoint, kind, value, limit)
	if ok {
		return true
	}
	secs := int64(math.Ceil(retryAfter.Seconds()))
	w.Header().Set("Retry-After", strconv.FormatInt(max(secs, 1), 10))
	writeError(w, http.StatusTooManyRequests, "rate_limited")
	return false
}

// checkLimit counts the request and reports whether it is within limit,
// recording an event when it is not. A limiter error lets the request
// through (E4): a cache outage must not become a login outage, and bcrypt
// still slows guessing.
func (a *Auth) checkLimit(r *http.Request, endpoint, kind, value string, limit Limit) (time.Duration, bool) {
	if limit.Requests < 0 {
		return 0, true
	}
	d, err := a.limiter.Allow(r.Context(), endpoint+":"+kind+":"+value, limit)
	if errors.Is(err, errRateLimiterFull) {
		a.warnLimiterFull.Do(func() {
			a.logger.WarnContext(r.Context(), "goauth: memory rate limiter full, new keys pass uncounted; "+
				"use a shared limiter such as Redis under this load")
		})
		return 0, true
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "goauth: rate limiter failed, request allowed", "err", err)
		return 0, true
	}
	if d.Allowed {
		return 0, true
	}
	a.audit(r, EventRateLimitExceeded, OutcomeDenied, "", "endpoint", endpoint, "key", kind)
	return d.RetryAfter, false
}
