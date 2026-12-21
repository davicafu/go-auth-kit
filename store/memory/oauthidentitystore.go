package memory

import (
	"context"
	"sync"

	goauth "github.com/davicafu/go-auth-kit"
)

type identityKey struct{ provider, subject string }

// OAuthIdentityStore is an in-memory goauth.OAuthIdentityStore. Create it
// with NewOAuthIdentityStore.
type OAuthIdentityStore struct {
	mu         sync.Mutex
	identities map[identityKey]goauth.OAuthIdentity
}

var _ goauth.OAuthIdentityStore = (*OAuthIdentityStore)(nil)

// NewOAuthIdentityStore returns an empty OAuthIdentityStore.
func NewOAuthIdentityStore() *OAuthIdentityStore {
	return &OAuthIdentityStore{identities: make(map[identityKey]goauth.OAuthIdentity)}
}

// Create implements goauth.OAuthIdentityStore.
func (s *OAuthIdentityStore) Create(_ context.Context, i goauth.OAuthIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := identityKey{i.Provider, i.Subject}
	if _, ok := s.identities[k]; ok {
		return goauth.ErrIdentityTaken
	}
	s.identities[k] = i
	return nil
}

// DeleteAllForUser implements goauth.OAuthIdentityStore.
func (s *OAuthIdentityStore) DeleteAllForUser(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, i := range s.identities {
		if i.UserID == userID {
			delete(s.identities, k)
		}
	}
	return nil
}

// Get implements goauth.OAuthIdentityStore.
func (s *OAuthIdentityStore) Get(_ context.Context, provider, subject string) (goauth.OAuthIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.identities[identityKey{provider, subject}]
	if !ok {
		return goauth.OAuthIdentity{}, goauth.ErrIdentityNotFound
	}
	return i, nil
}
