package goauth

import (
	"context"
	"time"
)

// Passkey is a WebAuthn credential registered to a user (FR-40).
type Passkey struct {
	ID         []byte // the credential ID chosen by the authenticator
	UserID     string
	Data       []byte // the PasskeyCeremony's credential record, opaque to goauth
	CreatedAt  time.Time
	LastUsedAt time.Time // zero until the first sign-in
}

// PasskeyStore persists passkeys. Implementations must be safe for
// concurrent use.
type PasskeyStore interface {
	// Create stores p. It returns ErrPasskeyExists, and stores nothing, if
	// a passkey with the same ID exists, for any user, including under
	// concurrent calls.
	Create(ctx context.Context, p Passkey) error
	// ListForUser returns the user's passkeys, oldest CreatedAt first, or
	// none.
	ListForUser(ctx context.Context, userID string) ([]Passkey, error)
	// Update replaces Data and LastUsedAt of the passkey with p's ID and
	// UserID, only if its stored Data still equals prevData
	// (compare-and-swap), so a concurrent sign-in cannot move the
	// signature counter back. It returns ErrPasskeyNotFound if there is no
	// such passkey or its Data has changed.
	Update(ctx context.Context, p Passkey, prevData []byte) error
	// Delete removes the user's passkey with that ID. It returns
	// ErrPasskeyNotFound if the user has none with that ID.
	Delete(ctx context.Context, userID string, id []byte) error
	// DeleteAllForUser removes every passkey of the user.
	DeleteAllForUser(ctx context.Context, userID string) error
}
