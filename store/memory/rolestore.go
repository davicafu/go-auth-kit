package memory

import (
	"context"
	"sync"

	goauth "github.com/davicafu/go-auth-kit"
)

// RoleStore is an in-memory goauth.RoleStore. Create it with NewRoleStore.
type RoleStore struct {
	mu     sync.RWMutex
	byUser map[string]map[string]struct{}
}

var _ goauth.RoleStore = (*RoleStore)(nil)

// NewRoleStore returns an empty RoleStore.
func NewRoleStore() *RoleStore {
	return &RoleStore{byUser: make(map[string]map[string]struct{})}
}

// Roles implements goauth.RoleStore.
func (s *RoleStore) Roles(_ context.Context, userID string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	roles := make([]string, 0, len(s.byUser[userID]))
	for r := range s.byUser[userID] {
		roles = append(roles, r)
	}
	return roles, nil
}

// Assign implements goauth.RoleStore.
func (s *RoleStore) Assign(_ context.Context, userID, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byUser[userID] == nil {
		s.byUser[userID] = make(map[string]struct{})
	}
	s.byUser[userID][role] = struct{}{}
	return nil
}

// Unassign implements goauth.RoleStore.
func (s *RoleStore) Unassign(_ context.Context, userID, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byUser[userID], role)
	if len(s.byUser[userID]) == 0 {
		delete(s.byUser, userID)
	}
	return nil
}
