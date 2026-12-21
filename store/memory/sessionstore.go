package memory

import (
	"context"
	"errors"
	"sync"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

var errHashTaken = errors.New("memory: token hash already exists")

// SessionStore is an in-memory goauth.SessionStore. Create it with
// NewSessionStore. Expired sessions are not purged; they are rejected on use.
type SessionStore struct {
	mu     sync.RWMutex
	byHash map[string]goauth.Session
}

var _ goauth.SessionStore = (*SessionStore)(nil)

// NewSessionStore returns an empty SessionStore.
func NewSessionStore() *SessionStore {
	return &SessionStore{byHash: make(map[string]goauth.Session)}
}

// Create implements goauth.SessionStore.
func (s *SessionStore) Create(_ context.Context, sess goauth.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byHash[sess.IDHash]; ok {
		return errHashTaken
	}
	s.byHash[sess.IDHash] = sess
	return nil
}

// Get implements goauth.SessionStore.
func (s *SessionStore) Get(_ context.Context, idHash string) (goauth.Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.byHash[idHash]
	if !ok {
		return goauth.Session{}, goauth.ErrTokenNotFound
	}
	return sess, nil
}

// Touch implements goauth.SessionStore.
func (s *SessionStore) Touch(_ context.Context, idHash string, lastSeenAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byHash[idHash]
	if !ok {
		return goauth.ErrTokenNotFound
	}
	sess.LastSeenAt = lastSeenAt
	s.byHash[idHash] = sess
	return nil
}

// Delete implements goauth.SessionStore.
func (s *SessionStore) Delete(_ context.Context, idHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byHash, idHash)
	return nil
}

// DeleteAllForUser implements goauth.SessionStore.
func (s *SessionStore) DeleteAllForUser(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, sess := range s.byHash {
		if sess.UserID == userID {
			delete(s.byHash, h)
		}
	}
	return nil
}

// RefreshTokenStore is an in-memory goauth.RefreshTokenStore. Create it
// with NewRefreshTokenStore.
type RefreshTokenStore struct {
	mu     sync.RWMutex
	byHash map[string]goauth.RefreshToken
}

var _ goauth.RefreshTokenStore = (*RefreshTokenStore)(nil)

// NewRefreshTokenStore returns an empty RefreshTokenStore.
func NewRefreshTokenStore() *RefreshTokenStore {
	return &RefreshTokenStore{byHash: make(map[string]goauth.RefreshToken)}
}

// Create implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Create(_ context.Context, t goauth.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byHash[t.IDHash]; ok {
		return errHashTaken
	}
	s.byHash[t.IDHash] = t
	return nil
}

// Get implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Get(_ context.Context, idHash string) (goauth.RefreshToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.byHash[idHash]
	if !ok {
		return goauth.RefreshToken{}, goauth.ErrTokenNotFound
	}
	return t, nil
}

// Revoke implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Revoke(_ context.Context, idHash string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.byHash[idHash]; ok && !t.Revoked() {
		t.RevokedAt = at
		s.byHash[idHash] = t
	}
	return nil
}

// RevokeAllForUser implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) RevokeAllForUser(_ context.Context, userID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, t := range s.byHash {
		if t.UserID == userID && !t.Revoked() {
			t.RevokedAt = at
			s.byHash[h] = t
		}
	}
	return nil
}
