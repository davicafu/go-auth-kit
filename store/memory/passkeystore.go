package memory

import (
	"bytes"
	"context"
	"slices"
	"sync"

	goauth "github.com/davicafu/go-auth-kit"
)

// PasskeyStore is an in-memory goauth.PasskeyStore. Create it with
// NewPasskeyStore.
type PasskeyStore struct {
	mu   sync.Mutex
	byID map[string]goauth.Passkey
}

var _ goauth.PasskeyStore = (*PasskeyStore)(nil)

// NewPasskeyStore returns an empty PasskeyStore.
func NewPasskeyStore() *PasskeyStore {
	return &PasskeyStore{byID: make(map[string]goauth.Passkey)}
}

// clonePasskey copies the byte slices, so callers never share them with
// the store.
func clonePasskey(p goauth.Passkey) goauth.Passkey {
	p.ID, p.Data = bytes.Clone(p.ID), bytes.Clone(p.Data)
	return p
}

// Create implements goauth.PasskeyStore.
func (s *PasskeyStore) Create(_ context.Context, p goauth.Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byID[string(p.ID)]; ok {
		return goauth.ErrPasskeyExists
	}
	s.byID[string(p.ID)] = clonePasskey(p)
	return nil
}

// ListForUser implements goauth.PasskeyStore.
func (s *PasskeyStore) ListForUser(_ context.Context, userID string) ([]goauth.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []goauth.Passkey
	for _, p := range s.byID {
		if p.UserID == userID {
			out = append(out, clonePasskey(p))
		}
	}
	slices.SortFunc(out, func(a, b goauth.Passkey) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return bytes.Compare(a.ID, b.ID)
	})
	return out, nil
}

// Update implements goauth.PasskeyStore.
func (s *PasskeyStore) Update(_ context.Context, p goauth.Passkey, prevData []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.byID[string(p.ID)]
	if !ok || cur.UserID != p.UserID || !bytes.Equal(cur.Data, prevData) {
		return goauth.ErrPasskeyNotFound
	}
	cur.Data, cur.LastUsedAt = bytes.Clone(p.Data), p.LastUsedAt
	s.byID[string(p.ID)] = cur
	return nil
}

// Delete implements goauth.PasskeyStore.
func (s *PasskeyStore) Delete(_ context.Context, userID string, id []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.byID[string(id)]
	if !ok || cur.UserID != userID {
		return goauth.ErrPasskeyNotFound
	}
	delete(s.byID, string(id))
	return nil
}

// DeleteAllForUser implements goauth.PasskeyStore.
func (s *PasskeyStore) DeleteAllForUser(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, p := range s.byID {
		if p.UserID == userID {
			delete(s.byID, id)
		}
	}
	return nil
}
