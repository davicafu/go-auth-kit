package redis

import (
	"context"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	goauth "github.com/davicafu/go-auth-kit"
)

// RateLimiter is a goauth.RateLimiter on Redis, shared by every instance
// of the service. Each key is one counter that expires with its window.
// It touches a single key per call, so unlike the stores it also works on
// Redis Cluster.
type RateLimiter struct {
	c      goredis.UniversalClient
	prefix string
}

var _ goauth.RateLimiter = (*RateLimiter)(nil)

// NewRateLimiter returns a RateLimiter that uses c.
func NewRateLimiter(c goredis.UniversalClient, opts ...Option) *RateLimiter {
	return &RateLimiter{c: c, prefix: resolve(opts).prefix}
}

// allowScript counts a request and returns the count and the milliseconds
// left in the window. A counter without an expiry is a new window (its
// first request), so it gets one; the window never extends after that.
// KEYS: counter. ARGV: window in ms.
var allowScript = goredis.NewScript(`
local n = redis.call('INCR', KEYS[1])
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {n, ttl}`)

// Allow implements goauth.RateLimiter.
func (l *RateLimiter) Allow(ctx context.Context, key string, limit goauth.Limit) (goauth.Decision, error) {
	res, err := allowScript.Run(ctx, l.c, []string{l.prefix + "ratelimit:" + key}, limit.Window.Milliseconds()).Int64Slice()
	if err != nil {
		return goauth.Decision{}, fmt.Errorf("redis: rate limit: %w", err)
	}
	if res[0] <= int64(limit.Requests) {
		return goauth.Decision{Allowed: true}, nil
	}
	return goauth.Decision{RetryAfter: time.Duration(res[1]) * time.Millisecond}, nil
}
