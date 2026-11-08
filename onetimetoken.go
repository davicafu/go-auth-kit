package goauth

import (
	"context"
	"time"
)

// Purposes of one-time tokens.
const (
	PurposePasswordReset = "password_reset"
	PurposeMagicLink     = "magic_link"
)

// OneTimeToken is a single-use token sent by email, for a password reset
// or a magic link. Only the SHA-256 hash of the token is stored.
type OneTimeToken struct {
	IDHash    string
	Purpose   string // PurposePasswordReset or PurposeMagicLink
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// OneTimeTokenStore persists one-time tokens. Implementations must be safe
// for concurrent use. They may delete a token once its ExpiresAt has passed.
type OneTimeTokenStore interface {
	// Create stores t. It returns a non-nil error, and stores nothing, if
	// a token with the same IDHash exists.
	Create(ctx context.Context, t OneTimeToken) error
	// Consume deletes and returns the token with that hash and purpose, in
	// one atomic step, so that concurrent calls succeed at most once. It
	// returns ErrTokenNotFound if there is no such token, if its purpose
	// differs (and then leaves it in place) or if it has expired at now.
	Consume(ctx context.Context, idHash, purpose string, now time.Time) (OneTimeToken, error)
	// DeleteAllForUser removes every token of the user with that purpose.
	DeleteAllForUser(ctx context.Context, userID, purpose string) error
}
