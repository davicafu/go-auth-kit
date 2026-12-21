package redis_test

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/redis"
	"github.com/davicafu/go-auth-kit/storetest"
)

const addrEnv = "GOAUTH_TEST_REDIS_ADDR"

// newClient returns a client and a key prefix unique to the test. Keys
// under the prefix are deleted when the test ends.
func newClient(t *testing.T) (goredis.UniversalClient, string) {
	t.Helper()
	addr := os.Getenv(addrEnv)
	if addr == "" {
		t.Skipf("%s not set; start compose.yaml to run the Redis tests", addrEnv)
	}
	c := goredis.NewClient(&goredis.Options{Addr: addr})
	prefix := "goauth_test:" + rand.Text()[:12] + ":"
	t.Cleanup(func() {
		ctx := context.Background()
		for _, k := range keys(t, c, prefix) {
			c.Del(ctx, k)
		}
		_ = c.Close()
	})
	return c, prefix
}

func keys(t *testing.T, c goredis.UniversalClient, prefix string) []string {
	t.Helper()
	var out []string
	iter := c.Scan(context.Background(), 0, prefix+"*", 100).Iterator()
	for iter.Next(context.Background()) {
		out = append(out, iter.Val())
	}
	if err := iter.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSessionStore(t *testing.T) {
	storetest.TestSessionStore(t, func(t *testing.T) goauth.SessionStore {
		c, prefix := newClient(t)
		return redis.NewSessionStore(c, redis.WithKeyPrefix(prefix))
	})
}

func TestRefreshTokenStore(t *testing.T) {
	storetest.TestRefreshTokenStore(t, func(t *testing.T) goauth.RefreshTokenStore {
		c, prefix := newClient(t)
		return redis.NewRefreshTokenStore(c, redis.WithKeyPrefix(prefix))
	})
}

// Every key, including the per-user indexes, expires with the last entry,
// so Redis memory stays bounded without a cleanup job.
func TestKeysExpireAtExpiresAt(t *testing.T) {
	ctx := context.Background()
	c, prefix := newClient(t)
	sessions := redis.NewSessionStore(c, redis.WithKeyPrefix(prefix))
	tokens := redis.NewRefreshTokenStore(c, redis.WithKeyPrefix(prefix))
	now := time.Now()
	soon := now.Add(300 * time.Millisecond)

	if err := sessions.Create(ctx, goauth.Session{IDHash: "s1", UserID: "u1", CreatedAt: now,
		ExpiresAt: soon, LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := tokens.Create(ctx, goauth.RefreshToken{IDHash: "t1", UserID: "u1", CreatedAt: now,
		ExpiresAt: soon}); err != nil {
		t.Fatal(err)
	}
	if n := len(keys(t, c, prefix)); n == 0 {
		t.Fatal("no keys written")
	}

	deadline := time.Now().Add(3 * time.Second)
	for len(keys(t, c, prefix)) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("keys still present after expiry: %v", keys(t, c, prefix))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := sessions.Get(ctx, "s1"); !errors.Is(err, goauth.ErrTokenNotFound) {
		t.Fatalf("expired session: got %v, want ErrTokenNotFound", err)
	}
}

// The per-user index lives as long as the longest entry it lists.
func TestUserIndexOutlivesShortEntries(t *testing.T) {
	ctx := context.Background()
	c, prefix := newClient(t)
	sessions := redis.NewSessionStore(c, redis.WithKeyPrefix(prefix))
	now := time.Now()
	long := goauth.Session{IDHash: "long", UserID: "u1", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now}
	short := goauth.Session{IDHash: "short", UserID: "u1", CreatedAt: now, ExpiresAt: now.Add(200 * time.Millisecond), LastSeenAt: now}
	if err := sessions.Create(ctx, long); err != nil {
		t.Fatal(err)
	}
	if err := sessions.Create(ctx, short); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if err := sessions.DeleteAllForUser(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Get(ctx, "long"); !errors.Is(err, goauth.ErrTokenNotFound) {
		t.Fatalf("long session survived DeleteAllForUser: %v", err)
	}
}

// Expired members leave the per-user index when the user creates a new
// entry, so the index of an active user does not grow without bound.
func TestUserIndexDropsExpiredMembers(t *testing.T) {
	ctx := context.Background()
	c, prefix := newClient(t)
	tokens := redis.NewRefreshTokenStore(c, redis.WithKeyPrefix(prefix))
	// Times come from the Redis clock: a container's clock can be off the
	// host's by more than the 200ms these entries live.
	now := redisNow(t, c)
	// A long-lived token keeps the index alive past the short ones.
	if err := tokens.Create(ctx, goauth.RefreshToken{IDHash: "long", UserID: "u1", CreatedAt: now,
		ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"old1", "old2"} {
		if err := tokens.Create(ctx, goauth.RefreshToken{IDHash: h, UserID: "u1", CreatedAt: now,
			ExpiresAt: now.Add(200 * time.Millisecond)}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(400 * time.Millisecond)
	now = redisNow(t, c)
	if err := tokens.Create(ctx, goauth.RefreshToken{IDHash: "new", UserID: "u1", CreatedAt: now,
		ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	n, err := c.ZCard(ctx, prefix+"user_refresh:u1").Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("index holds %d members, want 2 (long, new)", n)
	}
}

// An entry already expired by the Redis clock is an error, not a silent
// success whose key Redis deletes at once.
func TestCreateRejectsPastExpiry(t *testing.T) {
	ctx := context.Background()
	c, prefix := newClient(t)
	sessions := redis.NewSessionStore(c, redis.WithKeyPrefix(prefix))
	past := time.Now().Add(-time.Minute)
	err := sessions.Create(ctx, goauth.Session{IDHash: "s1", UserID: "u1", CreatedAt: past,
		ExpiresAt: past.Add(time.Second), LastSeenAt: past})
	if err == nil {
		t.Fatal("Create with a past ExpiresAt succeeded")
	}
}

// Times past 2262 overflow Unix nanoseconds; they must round-trip.
func TestFarFutureTimesRoundTrip(t *testing.T) {
	ctx := context.Background()
	c, prefix := newClient(t)
	sessions := redis.NewSessionStore(c, redis.WithKeyPrefix(prefix))
	now := time.Now().UTC()
	far := time.Date(2300, 1, 2, 3, 4, 5, 6, time.UTC)
	if err := sessions.Create(ctx, goauth.Session{IDHash: "s1", UserID: "u1", CreatedAt: now,
		ExpiresAt: far, LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	got, err := sessions.Get(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.Equal(far) || !got.CreatedAt.Equal(now) {
		t.Fatalf("times = %v, %v; want %v, %v", got.CreatedAt, got.ExpiresAt, now, far)
	}
}

// Redis Cluster is unsupported, so a cluster client fails at wiring time
// instead of on the first login.
func TestConstructorsRejectClusterClient(t *testing.T) {
	c := goredis.NewClusterClient(&goredis.ClusterOptions{Addrs: []string{"127.0.0.1:1"}})
	defer func() { _ = c.Close() }()
	for name, build := range map[string]func(){
		"sessions": func() { redis.NewSessionStore(c) },
		"tokens":   func() { redis.NewRefreshTokenStore(c) },
		"one-time": func() { redis.NewOneTimeTokenStore(c) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("no panic for a cluster client")
				}
			}()
			build()
		})
	}
}

func TestOneTimeTokenStore(t *testing.T) {
	storetest.TestOneTimeTokenStore(t, func(t *testing.T) goauth.OneTimeTokenStore {
		c, prefix := newClient(t)
		return redis.NewOneTimeTokenStore(c, redis.WithKeyPrefix(prefix))
	})
}

func TestRateLimiter(t *testing.T) {
	storetest.TestRateLimiter(t, func(t *testing.T) goauth.RateLimiter {
		c, prefix := newClient(t)
		return redis.NewRateLimiter(c, redis.WithKeyPrefix(prefix))
	})
}

// Rate-limit counters expire with their window.
func TestRateLimiterKeysExpire(t *testing.T) {
	c, prefix := newClient(t)
	l := redis.NewRateLimiter(c, redis.WithKeyPrefix(prefix))
	if _, err := l.Allow(context.Background(), "login:ip:192.0.2.1", goauth.Limit{Requests: 1, Window: 200 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if len(keys(t, c, prefix)) != 1 {
		t.Fatal("no key written")
	}
	time.Sleep(400 * time.Millisecond)
	if k := keys(t, c, prefix); len(k) != 0 {
		t.Fatalf("keys left after the window: %v", k)
	}
}

// The rate limiter touches one key per call, so it works on Redis Cluster.
func TestRateLimiterAcceptsClusterClient(*testing.T) {
	c := goredis.NewClusterClient(&goredis.ClusterOptions{Addrs: []string{"127.0.0.1:1"}})
	defer func() { _ = c.Close() }()
	redis.NewRateLimiter(c)
}

func redisNow(t *testing.T, c goredis.UniversalClient) time.Time {
	t.Helper()
	now, err := c.Time(context.Background()).Result()
	if err != nil {
		t.Fatal(err)
	}
	return now
}
