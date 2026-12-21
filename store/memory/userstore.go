// Package memory provides in-memory implementations of the goauth ports.
// They are meant for tests and single-instance development: data is lost
// on restart, and expired or revoked entries are never purged, so memory
// grows with every login. Use a persistent store in production.
package memory

import (
	"context"
	"errors"
	"sync"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// UserStore is an in-memory goauth.UserStore. The zero value is not
// usable; create it with NewUserStore.
type UserStore struct {
	mu        sync.RWMutex
	byID      map[string]goauth.User
	idByEmail map[string]string // email -> ID
}

var _ goauth.UserStore = (*UserStore)(nil)

var errUserIDTaken = errors.New("memory: user ID already exists")

// NewUserStore returns an empty UserStore.
func NewUserStore() *UserStore {
	return &UserStore{
		byID:      make(map[string]goauth.User),
		idByEmail: make(map[string]string),
	}
}

// Create implements goauth.UserStore.
func (s *UserStore) Create(_ context.Context, u goauth.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.idByEmail[u.Email]; ok {
		return goauth.ErrEmailTaken
	}
	if _, ok := s.byID[u.ID]; ok {
		return errUserIDTaken
	}
	s.byID[u.ID] = u
	s.idByEmail[u.Email] = u.ID
	return nil
}

// GetByEmail implements goauth.UserStore.
func (s *UserStore) GetByEmail(_ context.Context, email string) (goauth.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.idByEmail[email]
	if !ok {
		return goauth.User{}, goauth.ErrUserNotFound
	}
	return s.byID[id], nil
}

// GetByID implements goauth.UserStore.
func (s *UserStore) GetByID(_ context.Context, id string) (goauth.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byID[id]
	if !ok {
		return goauth.User{}, goauth.ErrUserNotFound
	}
	return u, nil
}

// UpdatePasswordHash implements goauth.UserStore.
func (s *UserStore) UpdatePasswordHash(_ context.Context, id, oldHash, newHash string, updatedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byID[id]
	if !ok {
		return goauth.ErrUserNotFound
	}
	if u.PasswordHash != oldHash {
		return goauth.ErrPasswordHashChanged
	}
	u.PasswordHash = newHash
	u.UpdatedAt = updatedAt
	s.byID[id] = u
	return nil
}
