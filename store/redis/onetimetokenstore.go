package redis

import (
	"context"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	goauth "github.com/davicafu/go-auth-kit"
)

// OneTimeTokenStore is a goauth.OneTimeTokenStore on Redis. Tokens expire
// at their ExpiresAt; a per-user, per-purpose index serves
// DeleteAllForUser.
type OneTimeTokenStore struct {
	c      goredis.UniversalClient
	prefix string
}

var _ goauth.OneTimeTokenStore = (*OneTimeTokenStore)(nil)

// NewOneTimeTokenStore returns a OneTimeTokenStore that uses c. It panics
// if c is a *goredis.ClusterClient.
func NewOneTimeTokenStore(c goredis.UniversalClient, opts ...Option) *OneTimeTokenStore {
	mustNotBeCluster(c)
	return &OneTimeTokenStore{c: c, prefix: resolve(opts).prefix}
}

func (s *OneTimeTokenStore) key(idHash string) string { return s.prefix + "ott:" + idHash }
func (s *OneTimeTokenStore) index(userID, purpose string) string {
	return s.prefix + "user_ott:" + purpose + ":" + userID
}

// Create implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) Create(ctx context.Context, t goauth.OneTimeToken) error {
	return create(ctx, s.c, s.key(t.IDHash), s.index(t.UserID, t.Purpose), t.IDHash, t.ExpiresAt,
		"purpose", t.Purpose,
		"user_id", t.UserID,
		"created_at", formatTime(t.CreatedAt),
		"expires_at", formatTime(t.ExpiresAt),
		"data", string(t.Data))
}

// consumeScript deletes the token and its index entry and returns its
// fields, if it exists with the given purpose; otherwise it changes
// nothing and returns an empty list.
// KEYS: token. ARGV: purpose, index key prefix (ending in "<purpose>:"),
// token hash (its index member).
var consumeScript = goredis.NewScript(`
local h = redis.call('HGETALL', KEYS[1])
if #h == 0 then return {} end
local f = {}
for i = 1, #h, 2 do f[h[i]] = h[i + 1] end
if f['purpose'] ~= ARGV[1] then return {} end
redis.call('DEL', KEYS[1])
redis.call('ZREM', ARGV[2] .. f['user_id'], ARGV[3])
return h`)

// Consume implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) Consume(ctx context.Context, idHash, purpose string, now time.Time) (goauth.OneTimeToken, error) {
	res, err := consumeScript.Run(ctx, s.c, []string{s.key(idHash)}, purpose, s.index("", purpose), idHash).StringSlice()
	if err != nil && !errors.Is(err, goredis.Nil) {
		return goauth.OneTimeToken{}, fmt.Errorf("redis: consume one-time token: %w", err)
	}
	if len(res) == 0 {
		return goauth.OneTimeToken{}, goauth.ErrTokenNotFound
	}
	h := make(map[string]string, len(res)/2)
	for i := 0; i+1 < len(res); i += 2 {
		h[res[i]] = res[i+1]
	}
	t := goauth.OneTimeToken{IDHash: idHash, Purpose: purpose, UserID: h["user_id"]}
	if d := h["data"]; d != "" {
		t.Data = []byte(d)
	}
	if err := parseTimes(h, map[string]*time.Time{"created_at": &t.CreatedAt, "expires_at": &t.ExpiresAt}); err != nil {
		return goauth.OneTimeToken{}, err
	}
	if !now.Before(t.ExpiresAt) {
		return goauth.OneTimeToken{}, goauth.ErrTokenNotFound
	}
	return t, nil
}

// DeleteAllForUser implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) DeleteAllForUser(ctx context.Context, userID, purpose string) error {
	if err := deleteAllScript.Run(ctx, s.c, []string{s.index(userID, purpose)}, s.key("")).Err(); err != nil {
		return fmt.Errorf("redis: delete one-time tokens: %w", err)
	}
	return nil
}
