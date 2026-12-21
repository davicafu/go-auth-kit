package goauth_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

var limitsOff = goauth.Limit{Requests: -1}

func withLimits(l goauth.RateLimits) func(*goauth.Config) {
	return func(c *goauth.Config) { c.RateLimits = l }
}

func (e *env) tryLogin(t *testing.T, email, password string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, "POST", "/auth/login", map[string]string{"email": email, "password": password}, opts...)
}

func wantRateLimited(t *testing.T, w *httptest.ResponseRecorder, retryAfter string) {
	t.Helper()
	wantError(t, w, http.StatusTooManyRequests, "rate_limited")
	if got := w.Header().Get("Retry-After"); got != retryAfter {
		t.Fatalf("Retry-After = %q, want %q", got, retryAfter)
	}
}

// FR-30/FR-31/FR-32: login is limited per client IP; a blocked request is
// refused even with the right password, and the window resets.
func TestRateLimit_LoginPerIP(t *testing.T) {
	for name, strategy := range map[string]goauth.Strategy{"cookie": goauth.StrategyCookie, "jwt": goauth.StrategyJWT} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, strategy, withLimits(goauth.RateLimits{
				LoginPerIP: goauth.Limit{Requests: 2, Window: time.Minute}, LoginPerEmail: limitsOff,
			}))
			e.register(t, "ada@example.com")
			for range 2 {
				wantStatus(t, e.tryLogin(t, "ada@example.com", "wrong password"), http.StatusUnauthorized)
			}
			wantRateLimited(t, e.tryLogin(t, "ada@example.com", testPassword), "60")
			wantStatus(t, e.tryLogin(t, "ada@example.com", testPassword, withRemoteAddr("198.51.100.7:1")), http.StatusOK)

			e.clock.Advance(time.Minute)
			wantStatus(t, e.tryLogin(t, "ada@example.com", testPassword), http.StatusOK)
		})
	}
}

// FR-31: login is also limited per email, across IPs and letter case.
func TestRateLimit_LoginPerEmail(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, withLimits(goauth.RateLimits{
		LoginPerIP: limitsOff, LoginPerEmail: goauth.Limit{Requests: 2, Window: time.Minute},
	}))
	e.register(t, "ada@example.com")
	e.register(t, "bob@example.com")
	wantStatus(t, e.tryLogin(t, "ada@example.com", "wrong password", withRemoteAddr("198.51.100.1:1")), http.StatusUnauthorized)
	wantStatus(t, e.tryLogin(t, " ADA@example.com", "wrong password", withRemoteAddr("198.51.100.2:1")), http.StatusUnauthorized)
	wantRateLimited(t, e.tryLogin(t, "ada@example.com", testPassword, withRemoteAddr("198.51.100.3:1")), "60")
	wantStatus(t, e.tryLogin(t, "bob@example.com", testPassword, withRemoteAddr("198.51.100.3:1")), http.StatusOK)
}

func TestRateLimit_RegisterAndRefresh(t *testing.T) {
	limits := goauth.RateLimits{
		RegisterPerIP: goauth.Limit{Requests: 1, Window: time.Hour},
		RefreshPerIP:  goauth.Limit{Requests: 1, Window: time.Minute},
	}
	e := newEnv(t, goauth.StrategyJWT, withLimits(limits))
	e.register(t, "ada@example.com")
	wantRateLimited(t, e.do(t, "POST", "/auth/register",
		map[string]string{"email": "bob@example.com", "password": testPassword}), "3600")

	_, refresh := e.loginJWT(t, "ada@example.com")
	body := map[string]string{"refresh_token": refresh}
	wantStatus(t, e.do(t, "POST", "/auth/refresh", body), http.StatusOK)
	wantRateLimited(t, e.do(t, "POST", "/auth/refresh", body), "60")
}

// E3: limits are on by default, with these values.
func TestRateLimit_Defaults(t *testing.T) {
	t.Run("login per IP: 14 a minute", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		for i := range 14 {
			wantStatus(t, e.tryLogin(t, fmt.Sprintf("u%d@example.com", i), "wrong password"), http.StatusUnauthorized)
		}
		wantRateLimited(t, e.tryLogin(t, "u99@example.com", "wrong password"), "60")
	})
	t.Run("login per email: 7 in 15 minutes", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		for i := range 7 {
			wantStatus(t, e.tryLogin(t, "ada@example.com", "wrong password",
				withRemoteAddr(fmt.Sprintf("198.51.100.%d:1", i))), http.StatusUnauthorized)
		}
		wantRateLimited(t, e.tryLogin(t, "ada@example.com", "wrong password", withRemoteAddr("198.51.100.99:1")), "900")
	})
	t.Run("register per IP: 3 an hour", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		for i := range 3 {
			e.register(t, fmt.Sprintf("u%d@example.com", i))
		}
		wantRateLimited(t, e.do(t, "POST", "/auth/register",
			map[string]string{"email": "u9@example.com", "password": testPassword}), "3600")
	})
	t.Run("refresh per IP: 42 a minute", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyJWT)
		e.register(t, "ada@example.com")
		_, refresh := e.loginJWT(t, "ada@example.com")
		body := map[string]string{"refresh_token": refresh}
		for range 42 {
			wantStatus(t, e.do(t, "POST", "/auth/refresh", body), http.StatusOK)
		}
		wantRateLimited(t, e.do(t, "POST", "/auth/refresh", body), "60")
	})
}

func TestRateLimit_Off(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, withLimits(goauth.RateLimits{RegisterPerIP: limitsOff}))
	for i := range 5 {
		e.register(t, fmt.Sprintf("u%d@example.com", i))
	}
}

// recordingLimiter returns a fixed decision or error and records the keys.
type recordingLimiter struct {
	mu       sync.Mutex
	keys     []string
	decision goauth.Decision
	err      error
}

func (l *recordingLimiter) Allow(_ context.Context, key string, _ goauth.Limit) (goauth.Decision, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys = append(l.keys, key)
	return l.decision, l.err
}

// E4: a limiter failure lets the request through and is logged.
func TestRateLimit_FailsOpen(t *testing.T) {
	var logs bytes.Buffer
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.RateLimiter = &recordingLimiter{err: errors.New("redis down")}
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	e.register(t, "ada@example.com")
	e.loginCookie(t, "ada@example.com")
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "redis down") {
		t.Fatalf("limiter error not logged: %s", logs.String())
	}
}

// Retry-After is whole seconds, rounded up; the email never reaches the
// limiter in clear.
func TestRateLimit_CustomLimiter(t *testing.T) {
	l := &recordingLimiter{decision: goauth.Decision{RetryAfter: 1500 * time.Millisecond}}
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.RateLimiter = l })
	wantRateLimited(t, e.tryLogin(t, "ada@example.com", testPassword), "2")
	l.decision = goauth.Decision{Allowed: true}
	e.tryLogin(t, "ada@example.com", testPassword)
	for _, k := range l.keys {
		if strings.Contains(strings.ToLower(k), "ada") {
			t.Fatalf("limiter key %q contains the email", k)
		}
	}
	if len(l.keys) != 3 { // denied by IP; then IP and email
		t.Fatalf("keys = %v, want 3", l.keys)
	}
}

func TestNewRejectsInvalidRateLimits(t *testing.T) {
	for _, l := range []goauth.Limit{
		{Requests: 0, Window: time.Minute}, {Requests: 1}, {Requests: 1, Window: -time.Second}, {Requests: -2},
		{Requests: 1, Window: 500 * time.Microsecond}, // shared limiters count in milliseconds
	} {
		cfg := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
		cfg.RateLimits.LoginPerIP = l
		if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
			t.Fatalf("limit %+v: got %v, want ErrInvalidConfig", l, err)
		}
	}
}

// Per-IP limits group IPv6 clients by /64, the usual allocation for one
// site, so rotating addresses within it does not reset the count.
func TestRateLimit_IPv6GroupedBySlash64(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, withLimits(goauth.RateLimits{
		LoginPerIP: goauth.Limit{Requests: 2, Window: time.Minute}, LoginPerEmail: limitsOff,
	}))
	wantStatus(t, e.tryLogin(t, "a@example.com", "x", withRemoteAddr("[2001:db8::1]:1")), http.StatusUnauthorized)
	wantStatus(t, e.tryLogin(t, "a@example.com", "x", withRemoteAddr("[2001:db8::2]:1")), http.StatusUnauthorized)
	wantRateLimited(t, e.tryLogin(t, "a@example.com", "x", withRemoteAddr("[2001:db8::3]:1")), "60")
	wantStatus(t, e.tryLogin(t, "a@example.com", "x", withRemoteAddr("[2001:db8:0:1::1]:1")), http.StatusUnauthorized)
}
