package goauth

import (
	"context"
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
