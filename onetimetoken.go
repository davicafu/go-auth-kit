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

// OneTimeToken is a single-use token: sent by email for a password reset
// or a magic link, or held by the client between the two steps of an
// OAuth or passkey flow. Only the SHA-256 hash of the token is stored.
type OneTimeToken struct {
	IDHash    string
	Purpose   string // for example PurposePasswordReset or PurposeMagicLink
	UserID    string // empty when the flow has no user yet
	CreatedAt time.Time
	ExpiresAt time.Time
	// Data is optional state of the flow, stored and returned as is. Empty
	// for email tokens; a passkey ceremony's challenge state otherwise.
	Data []byte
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
