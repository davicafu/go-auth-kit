package memory

import (
	"bytes"
	"context"
	"sync"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// OneTimeTokenStore is an in-memory goauth.OneTimeTokenStore. Create it
// with NewOneTimeTokenStore. Expired tokens are not purged; they are
// rejected on use.
type OneTimeTokenStore struct {
	mu     sync.Mutex
	byHash map[string]goauth.OneTimeToken
}

var _ goauth.OneTimeTokenStore = (*OneTimeTokenStore)(nil)

// NewOneTimeTokenStore returns an empty OneTimeTokenStore.
func NewOneTimeTokenStore() *OneTimeTokenStore {
	return &OneTimeTokenStore{byHash: make(map[string]goauth.OneTimeToken)}
}

// Create implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) Create(_ context.Context, t goauth.OneTimeToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byHash[t.IDHash]; ok {
		return errHashTaken
	}
	t.Data = bytes.Clone(t.Data)
	s.byHash[t.IDHash] = t
	return nil
}

// Consume implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) Consume(_ context.Context, idHash, purpose string, now time.Time) (goauth.OneTimeToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.byHash[idHash]
	if !ok || t.Purpose != purpose {
		return goauth.OneTimeToken{}, goauth.ErrTokenNotFound
	}
	delete(s.byHash, idHash)
	if !now.Before(t.ExpiresAt) {
		return goauth.OneTimeToken{}, goauth.ErrTokenNotFound
	}
	return t, nil
}

// DeleteAllForUser implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) DeleteAllForUser(_ context.Context, userID, purpose string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, t := range s.byHash {
		if t.UserID == userID && t.Purpose == purpose {
			delete(s.byHash, h)
		}
	}
	return nil
}
