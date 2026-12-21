package storetest

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestRateLimiter runs the RateLimiter contract. newLimiter must return an
// empty, isolated limiter for each call. Windows are real time, because a
// shared limiter such as Redis keeps its own clock; the suite takes about a
// second.
func TestRateLimiter(t *testing.T, newLimiter func(t *testing.T) goauth.RateLimiter) {
	t.Helper()
	ctx := context.Background()

	allow := func(t *testing.T, l goauth.RateLimiter, key string, limit goauth.Limit) goauth.Decision {
		t.Helper()
		d, err := l.Allow(ctx, key, limit)
		if err != nil {
			t.Fatalf("Allow(%q): %v", key, err)
		}
		return d
	}

	t.Run("allows up to the limit, then denies until the window ends", func(t *testing.T) {
		l := newLimiter(t)
		limit := goauth.Limit{Requests: 3, Window: time.Minute}
		for i := range 3 {
			if d := allow(t, l, "k", limit); !d.Allowed {
				t.Fatalf("request %d denied: %+v", i+1, d)
			}
		}
		d := allow(t, l, "k", limit)
		if d.Allowed {
			t.Fatal("request 4 allowed")
		}
		if d.RetryAfter <= 0 || d.RetryAfter > time.Minute {
			t.Fatalf("RetryAfter = %v, want in (0, 1m]", d.RetryAfter)
		}
	})

	t.Run("a new window allows again", func(t *testing.T) {
		l := newLimiter(t)
		limit := goauth.Limit{Requests: 1, Window: 300 * time.Millisecond}
		allow(t, l, "k", limit)
		d := allow(t, l, "k", limit)
		if d.Allowed {
			t.Fatal("second request in the window allowed")
		}
		time.Sleep(d.RetryAfter + 50*time.Millisecond)
		if d := allow(t, l, "k", limit); !d.Allowed {
			t.Fatalf("request after the window denied: %+v", d)
		}
	})

	t.Run("the window starts at the first request", func(t *testing.T) {
		l := newLimiter(t)
		limit := goauth.Limit{Requests: 1, Window: 400 * time.Millisecond}
		allow(t, l, "k", limit)
		time.Sleep(200 * time.Millisecond)
		d := allow(t, l, "k", limit)
		if d.Allowed {
			t.Fatal("second request allowed")
		}
		// Denied requests count too, but they do not extend the window.
		if d.RetryAfter > 250*time.Millisecond {
			t.Fatalf("RetryAfter = %v, want at most the rest of the first window", d.RetryAfter)
		}
	})

	t.Run("keys are independent", func(t *testing.T) {
		l := newLimiter(t)
		limit := goauth.Limit{Requests: 1, Window: time.Minute}
		allow(t, l, "a", limit)
		if d := allow(t, l, "a", limit); d.Allowed {
			t.Fatal("second request for a allowed")
		}
		if d := allow(t, l, "b", limit); !d.Allowed {
			t.Fatalf("first request for b denied: %+v", d)
		}
	})

	t.Run("concurrent requests never exceed the limit", func(t *testing.T) {
		l := newLimiter(t)
		limit := goauth.Limit{Requests: 5, Window: time.Minute}
		var allowed atomic.Int32
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				d, err := l.Allow(ctx, "k", limit)
				if err != nil {
					t.Error(err)
					return
				}
				if d.Allowed {
					allowed.Add(1)
				}
			})
		}
		wg.Wait()
		if n := allowed.Load(); n != 5 {
			t.Fatalf("%d requests allowed, want 5", n)
		}
	})
}
