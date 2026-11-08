package goauth

import (
	"context"
	"time"
)

// OAuthIdentity links an account at an OAuth provider to a user (FR-22).
type OAuthIdentity struct {
	Provider  string // OAuthProvider.Name, for example "github"
	Subject   string // the provider's stable user ID
	UserID    string
	CreatedAt time.Time
}

// OAuthIdentityStore persists OAuth identities. Implementations must be
// safe for concurrent use.
type OAuthIdentityStore interface {
	// Create stores i. It returns ErrIdentityTaken, and stores nothing, if
	// an identity with the same Provider and Subject exists, including
	// under concurrent calls.
	Create(ctx context.Context, i OAuthIdentity) error
	// Get returns the identity with that provider and subject, or
	// ErrIdentityNotFound.
	Get(ctx context.Context, provider, subject string) (OAuthIdentity, error)
	// DeleteAllForUser removes every identity linked to the user.
	DeleteAllForUser(ctx context.Context, userID string) error
}
