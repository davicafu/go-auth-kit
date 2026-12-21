// Package redis implements the goauth SessionStore, RefreshTokenStore and
// RateLimiter ports on Redis 7 or later, through github.com/redis/go-redis/v9.
//
// Each entry is a hash that expires at its ExpiresAt, so Redis memory stays
// bounded without a cleanup job. A per-user sorted set, scored by expiry,
// indexes the entries for DeleteAllForUser and RevokeAllForUser; expired
// members are dropped whenever the user gets a new entry, and the index
// itself expires with the longest entry it lists. Every write is a Lua
// script, so it is atomic.
//
// Keys expire by the Redis server's clock, so it must agree with the
// application's clock (Config.Now): Create rejects an entry that has
// already expired by Redis time.
//
// Single-node and Sentinel deployments are supported. The session and
// refresh-token stores do not support Redis Cluster: their scripts touch
// an entry and its user index together, and those keys cannot share a
// hash slot because entries are looked up by hash alone. Their
// constructors panic when given a *goredis.ClusterClient. The rate
// limiter uses one key per call and works on Cluster.
package redis

import (
	"context"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// DefaultKeyPrefix is the prefix of every key unless WithKeyPrefix is used.
const DefaultKeyPrefix = "goauth:"

// Option configures a store.
type Option func(*options)

type options struct{ prefix string }

// WithKeyPrefix sets the prefix of every key the store writes, for example
// to share a Redis database between applications.
func WithKeyPrefix(prefix string) Option { return func(o *options) { o.prefix = prefix } }

// mustNotBeCluster panics for a Redis Cluster client, which the stores
// do not support.
func mustNotBeCluster(c goredis.UniversalClient) {
	if _, ok := c.(*goredis.ClusterClient); ok {
		panic("go-auth-kit/store/redis: Redis Cluster is not supported by the session and refresh-token stores")
	}
}

func resolve(opts []Option) options {
	o := options{prefix: DefaultKeyPrefix}
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

var (
	errDuplicate = errors.New("redis: duplicate key")
	errExpired   = errors.New("redis: ExpiresAt has already passed by the Redis clock")
)

// createScript stores a hash unless it exists or has already expired by
// the Redis clock, expires it at ARGV[1] (Unix ms), drops expired members
// from the user index, adds ARGV[2] to it scored by expiry and extends the
// index's expiry. Returns 1 when created, 0 on a duplicate, -1 when expired.
// KEYS: entry, user index. ARGV: expireAtMs, member, field, value, ...
var createScript = goredis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local exp = tonumber(ARGV[1])
if exp <= now then return -1 end
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1], unpack(ARGV, 3))
redis.call('PEXPIREAT', KEYS[1], ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
redis.call('ZADD', KEYS[2], ARGV[1], ARGV[2])
if redis.call('PEXPIRETIME', KEYS[2]) < exp then
  redis.call('PEXPIREAT', KEYS[2], ARGV[1])
end
return 1`)

func create(ctx context.Context, c goredis.UniversalClient, key, index, member string, expiresAt time.Time, fields ...string) error {
	args := make([]any, 0, 2+len(fields))
	args = append(args, expiresAt.UnixMilli(), member)
	for _, f := range fields {
		args = append(args, f)
	}
	created, err := createScript.Run(ctx, c, []string{key, index}, args...).Int()
	if err != nil {
		return fmt.Errorf("redis: create: %w", err)
	}
	switch created {
	case 0:
		return errDuplicate
	case -1:
		return fmt.Errorf("%w: %s", errExpired, expiresAt.UTC().Format(time.RFC3339Nano))
	}
	return nil
}

// formatTime encodes a time as RFC 3339 with nanoseconds, which unlike
// Unix nanoseconds covers every year, and the zero time as "".
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("redis: bad time %q: %w", s, err)
	}
	return t.UTC(), nil
}

// parseTimes parses the named fields of h into the given destinations.
func parseTimes(h map[string]string, dst map[string]*time.Time) error {
	for field, p := range dst {
		t, err := parseTime(h[field])
		if err != nil {
			return err
		}
		*p = t
	}
	return nil
}
