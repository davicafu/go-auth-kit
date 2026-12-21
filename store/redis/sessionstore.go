package redis

import (
	"context"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	goauth "github.com/davicafu/go-auth-kit"
)

// SessionStore is a goauth.SessionStore on Redis.
type SessionStore struct {
	c      goredis.UniversalClient
	prefix string
}

var _ goauth.SessionStore = (*SessionStore)(nil)

// NewSessionStore returns a SessionStore that uses c. It panics if c is a
// *goredis.ClusterClient.
func NewSessionStore(c goredis.UniversalClient, opts ...Option) *SessionStore {
	mustNotBeCluster(c)
	return &SessionStore{c: c, prefix: resolve(opts).prefix}
}

func (s *SessionStore) key(idHash string) string   { return s.prefix + "session:" + idHash }
func (s *SessionStore) index(userID string) string { return s.prefix + "user_sessions:" + userID }

// Create implements goauth.SessionStore.
func (s *SessionStore) Create(ctx context.Context, sess goauth.Session) error {
	return create(ctx, s.c, s.key(sess.IDHash), s.index(sess.UserID), sess.IDHash, sess.ExpiresAt,
		"user_id", sess.UserID,
		"created_at", formatTime(sess.CreatedAt),
		"expires_at", formatTime(sess.ExpiresAt),
		"last_seen_at", formatTime(sess.LastSeenAt),
		"user_agent", sess.UserAgent,
		"ip", sess.IP)
}

// Get implements goauth.SessionStore.
func (s *SessionStore) Get(ctx context.Context, idHash string) (goauth.Session, error) {
	h, err := s.c.HGetAll(ctx, s.key(idHash)).Result()
	if err != nil {
		return goauth.Session{}, fmt.Errorf("redis: get session: %w", err)
	}
	if len(h) == 0 {
		return goauth.Session{}, goauth.ErrTokenNotFound
	}
	sess := goauth.Session{IDHash: idHash, UserID: h["user_id"], UserAgent: h["user_agent"], IP: h["ip"]}
	err = parseTimes(h, map[string]*time.Time{
		"created_at": &sess.CreatedAt, "expires_at": &sess.ExpiresAt, "last_seen_at": &sess.LastSeenAt,
	})
	if err != nil {
		return goauth.Session{}, err
	}
	return sess, nil
}

var touchScript = goredis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HSET', KEYS[1], 'last_seen_at', ARGV[1])
return 1`)

// Touch implements goauth.SessionStore.
func (s *SessionStore) Touch(ctx context.Context, idHash string, lastSeenAt time.Time) error {
	ok, err := touchScript.Run(ctx, s.c, []string{s.key(idHash)}, formatTime(lastSeenAt)).Int()
	if err != nil {
		return fmt.Errorf("redis: touch session: %w", err)
	}
	if ok == 0 {
		return goauth.ErrTokenNotFound
	}
	return nil
}

// deleteScript removes an entry and its member in the user index.
// KEYS: entry. ARGV: index key prefix, member.
var deleteScript = goredis.NewScript(`
local user = redis.call('HGET', KEYS[1], 'user_id')
redis.call('DEL', KEYS[1])
if user then redis.call('ZREM', ARGV[1] .. user, ARGV[2]) end
return 1`)

// Delete implements goauth.SessionStore.
func (s *SessionStore) Delete(ctx context.Context, idHash string) error {
	if err := deleteScript.Run(ctx, s.c, []string{s.key(idHash)}, s.index(""), idHash).Err(); err != nil {
		return fmt.Errorf("redis: delete session: %w", err)
	}
	return nil
}

// deleteAllScript deletes every entry listed in the user index, then the index.
// KEYS: index. ARGV: entry key prefix.
var deleteAllScript = goredis.NewScript(`
for _, m in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
  redis.call('DEL', ARGV[1] .. m)
end
redis.call('DEL', KEYS[1])
return 1`)

// DeleteAllForUser implements goauth.SessionStore.
func (s *SessionStore) DeleteAllForUser(ctx context.Context, userID string) error {
	if err := deleteAllScript.Run(ctx, s.c, []string{s.index(userID)}, s.key("")).Err(); err != nil {
		return fmt.Errorf("redis: delete user sessions: %w", err)
	}
	return nil
}
