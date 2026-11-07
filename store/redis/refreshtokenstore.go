package redis

import (
	"context"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/davicafu/goauth"
)

// RefreshTokenStore is a goauth.RefreshTokenStore on Redis. Revoked tokens
// are kept, with RevokedAt set, until they expire.
type RefreshTokenStore struct {
	c      goredis.UniversalClient
	prefix string
}

var _ goauth.RefreshTokenStore = (*RefreshTokenStore)(nil)

// NewRefreshTokenStore returns a RefreshTokenStore that uses c.
func NewRefreshTokenStore(c goredis.UniversalClient, opts ...Option) *RefreshTokenStore {
	return &RefreshTokenStore{c: c, prefix: resolve(opts).prefix}
}

func (s *RefreshTokenStore) key(idHash string) string   { return s.prefix + "refresh:" + idHash }
func (s *RefreshTokenStore) index(userID string) string { return s.prefix + "user_refresh:" + userID }

// Create implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Create(ctx context.Context, t goauth.RefreshToken) error {
	return create(ctx, s.c, s.key(t.IDHash), s.index(t.UserID), t.IDHash, t.ExpiresAt,
		"user_id", t.UserID,
		"created_at", formatTime(t.CreatedAt),
		"expires_at", formatTime(t.ExpiresAt),
		"revoked_at", formatTime(t.RevokedAt),
		"user_agent", t.UserAgent,
		"ip", t.IP)
}

// Get implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Get(ctx context.Context, idHash string) (goauth.RefreshToken, error) {
	h, err := s.c.HGetAll(ctx, s.key(idHash)).Result()
	if err != nil {
		return goauth.RefreshToken{}, fmt.Errorf("redis: get refresh token: %w", err)
	}
	if len(h) == 0 {
		return goauth.RefreshToken{}, goauth.ErrTokenNotFound
	}
	t := goauth.RefreshToken{IDHash: idHash, UserID: h["user_id"], UserAgent: h["user_agent"], IP: h["ip"]}
	err = parseTimes(h, map[string]*time.Time{
		"created_at": &t.CreatedAt, "expires_at": &t.ExpiresAt, "revoked_at": &t.RevokedAt,
	})
	if err != nil {
		return goauth.RefreshToken{}, err
	}
	return t, nil
}

// revokeScript sets revoked_at on each listed key that exists and is still
// active, so the first RevokedAt is kept. KEYS: the token, or the user
// index. ARGV: revokedAt, then "" for a token or the token key prefix for
// an index.
var revokeScript = goredis.NewScript(`
local function revoke(key)
  if redis.call('HGET', key, 'revoked_at') == '' then
    redis.call('HSET', key, 'revoked_at', ARGV[1])
  end
end
if ARGV[2] == '' then
  revoke(KEYS[1])
else
  for _, m in ipairs(redis.call('SMEMBERS', KEYS[1])) do revoke(ARGV[2] .. m) end
end
return 1`)

// Revoke implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Revoke(ctx context.Context, idHash string, at time.Time) error {
	if err := revokeScript.Run(ctx, s.c, []string{s.key(idHash)}, formatTime(at), "").Err(); err != nil {
		return fmt.Errorf("redis: revoke refresh token: %w", err)
	}
	return nil
}

// RevokeAllForUser implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) RevokeAllForUser(ctx context.Context, userID string, at time.Time) error {
	err := revokeScript.Run(ctx, s.c, []string{s.index(userID)}, formatTime(at), s.key("")).Err()
	if err != nil {
		return fmt.Errorf("redis: revoke user refresh tokens: %w", err)
	}
	return nil
}
