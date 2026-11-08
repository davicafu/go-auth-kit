package goauth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Expired windows are dropped, so many one-off keys (for example a spray
// of IPs) do not grow memory without bound.
func TestMemoryRateLimiterDropsExpiredWindows(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m := newMemoryRateLimiter(func() time.Time { return now })
	limit := Limit{Requests: 1, Window: time.Second}
	for _, k := range []string{"a", "b", "c"} {
		if _, err := m.Allow(context.Background(), k, limit); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(sweepInterval)
	if _, err := m.Allow(context.Background(), "d", limit); err != nil {
		t.Fatal(err)
	}
	if n := len(m.windows); n != 1 {
		t.Fatalf("%d windows kept, want 1", n)
	}
}

// The memory limiter holds at most maxKeys windows. When full, new keys
// pass uncounted (fail open, like any limiter failure) and Auth warns
// once; keys already held are still counted.
func TestMemoryRateLimiterCapsKeys(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m := newMemoryRateLimiter(func() time.Time { return now })
	m.maxKeys = 2
	limit := Limit{Requests: 1, Window: time.Hour}
	ctx := context.Background()
	for _, k := range []string{"a", "b"} {
		if d, err := m.Allow(ctx, k, limit); err != nil || !d.Allowed {
			t.Fatalf("%s: %+v %v", k, d, err)
		}
	}
	for range 2 {
		d, err := m.Allow(ctx, "c", limit)
		if !errors.Is(err, errRateLimiterFull) || !d.Allowed {
			t.Fatalf("new key when full: %+v %v", d, err)
		}
	}
	if d, _ := m.Allow(ctx, "a", limit); d.Allowed {
		t.Fatal("held key no longer counted")
	}
	if n := len(m.windows); n != 2 {
		t.Fatalf("%d windows, want 2", n)
	}
	now = now.Add(time.Hour + sweepInterval)
	if d, err := m.Allow(ctx, "c", limit); err != nil || !d.Allowed {
		t.Fatalf("after expiry: %+v %v", d, err)
	}
}

func TestAuthWarnsOnceWhenLimiterFull(t *testing.T) {
	var logs bytes.Buffer
	m := newMemoryRateLimiter(time.Now)
	m.maxKeys = 1
	a := &Auth{limiter: m, logger: slog.New(slog.NewTextHandler(&logs, nil))}
	limit := Limit{Requests: 5, Window: time.Hour}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		w := httptest.NewRecorder()
		if !a.allow(w, httptest.NewRequest("POST", "/login", nil), "login", "ip", ip, limit) {
			t.Fatalf("%s denied", ip)
		}
	}
	if n := strings.Count(logs.String(), "rate limiter full"); n != 1 {
		t.Fatalf("warnings = %d, logs = %s", n, logs.String())
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("full limiter logged as an error: %s", logs.String())
	}
}
