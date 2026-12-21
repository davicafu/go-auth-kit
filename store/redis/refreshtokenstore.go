package redis

import (
	"context"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	goauth "github.com/davicafu/go-auth-kit"
)

// RefreshTokenStore is a goauth.RefreshTokenStore on Redis. Revoked tokens
// are kept, with RevokedAt set, until they expire.
type RefreshTokenStore struct {
	c      goredis.UniversalClient
	prefix string
}

var _ goauth.RefreshTokenStore = (*RefreshTokenStore)(nil)

// NewRefreshTokenStore returns a RefreshTokenStore that uses c. It panics
// if c is a *goredis.ClusterClient.
func NewRefreshTokenStore(c goredis.UniversalClient, opts ...Option) *RefreshTokenStore {
	mustNotBeCluster(c)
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

// revokeLua sets revoked_at to ARGV[1] on an active token, so the first
// RevokedAt is kept.
const revokeLua = `
local function revoke(key)
  if redis.call('HGET', key, 'revoked_at') == '' then
    redis.call('HSET', key, 'revoked_at', ARGV[1])
  end
end
`

// KEYS: token. ARGV: revokedAt.
var revokeOneScript = goredis.NewScript(revokeLua + `
revoke(KEYS[1])
return 1`)

// KEYS: user index. ARGV: revokedAt, token key prefix.
var revokeAllScript = goredis.NewScript(revokeLua + `
for _, m in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do revoke(ARGV[2] .. m) end
return 1`)

// Revoke implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Revoke(ctx context.Context, idHash string, at time.Time) error {
	if err := revokeOneScript.Run(ctx, s.c, []string{s.key(idHash)}, formatTime(at)).Err(); err != nil {
		return fmt.Errorf("redis: revoke refresh token: %w", err)
	}
	return nil
}

// RevokeAllForUser implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) RevokeAllForUser(ctx context.Context, userID string, at time.Time) error {
	err := revokeAllScript.Run(ctx, s.c, []string{s.index(userID)}, formatTime(at), s.key("")).Err()
	if err != nil {
		return fmt.Errorf("redis: revoke user refresh tokens: %w", err)
	}
	return nil
}
