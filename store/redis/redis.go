// Package redis implements the goauth SessionStore and RefreshTokenStore
// ports on Redis 7 or later, through github.com/redis/go-redis/v9.
//
// Each entry is a hash that expires at its ExpiresAt, so Redis memory stays
// bounded without a cleanup job. A per-user set indexes the entries for
// DeleteAllForUser and RevokeAllForUser and expires with the longest entry
// it lists. Every write is a Lua script, so it is atomic.
//
// Single-node and Sentinel deployments are supported. Redis Cluster is not:
// the scripts touch an entry and its user index together, and those keys
// cannot share a hash slot because entries are looked up by hash alone.
package redis

import (
	"context"
	"errors"
	"fmt"
	"strconv"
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

func resolve(opts []Option) options {
	o := options{prefix: DefaultKeyPrefix}
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

var errDuplicate = errors.New("redis: duplicate key")

// createScript stores a hash unless it exists, expires it at ARGV[1] (Unix
// ms), adds ARGV[2] to the user index and extends the index's expiry.
// KEYS: entry, user index. ARGV: expireAtMs, member, field, value, ...
var createScript = goredis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1], unpack(ARGV, 3))
redis.call('PEXPIREAT', KEYS[1], ARGV[1])
redis.call('SADD', KEYS[2], ARGV[2])
if redis.call('PEXPIRETIME', KEYS[2]) < tonumber(ARGV[1]) then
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
	if created == 0 {
		return errDuplicate
	}
	return nil
}

// formatTime encodes a time as Unix nanoseconds, and the zero time as "".
func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return strconv.FormatInt(t.UnixNano(), 10)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("redis: bad time %q: %w", s, err)
	}
	return time.Unix(0, n).UTC(), nil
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
