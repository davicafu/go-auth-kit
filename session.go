package goauth

import (
	"context"
	"time"
)

// Session is a server-side cookie session. Only the SHA-256 hash of the
// session ID is stored; the raw ID lives in the client's cookie.
type Session struct {
	IDHash     string
	UserID     string
	CreatedAt  time.Time
	ExpiresAt  time.Time // absolute expiry
	LastSeenAt time.Time // used for the idle timeout
	UserAgent  string
	IP         string
}

// SessionStore persists cookie sessions. Implementations must be safe for
// concurrent use. They may delete a session once its ExpiresAt has passed.
type SessionStore interface {
	// Create stores s. It returns a non-nil error, and stores nothing, if
	// a session with the same IDHash exists.
	Create(ctx context.Context, s Session) error
	// Get returns the session with that hash, or ErrTokenNotFound.
	Get(ctx context.Context, idHash string) (Session, error)
	// Touch sets LastSeenAt, leaving every other field untouched. It
	// returns ErrTokenNotFound if there is no such session.
	Touch(ctx context.Context, idHash string, lastSeenAt time.Time) error
	// Delete removes the session. Deleting a missing session is not an error.
	Delete(ctx context.Context, idHash string) error
	// DeleteAllForUser removes every session of the user.
	DeleteAllForUser(ctx context.Context, userID string) error
}

// RefreshToken is an opaque, long-lived token used to obtain new access
// tokens. Only the SHA-256 hash of the token is stored.
type RefreshToken struct {
	IDHash    string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time // fixed: refresh tokens are not rotated or extended
	RevokedAt time.Time // zero means active
	UserAgent string
	IP        string
}

// Revoked reports whether the token has been revoked.
func (t RefreshToken) Revoked() bool { return !t.RevokedAt.IsZero() }

// RefreshTokenStore persists refresh tokens. Implementations must be safe
// for concurrent use. Revoked tokens are kept (with RevokedAt set) so they
// can be audited; implementations may delete a token once its ExpiresAt
// has passed.
type RefreshTokenStore interface {
	// Create stores t. It returns a non-nil error, and stores nothing, if
	// a token with the same IDHash exists.
	Create(ctx context.Context, t RefreshToken) error
	// Get returns the token with that hash, or ErrTokenNotFound.
	Get(ctx context.Context, idHash string) (RefreshToken, error)
	// Revoke sets RevokedAt if the token is active. Revoking a missing or
	// already revoked token is not an error and keeps the first RevokedAt.
	Revoke(ctx context.Context, idHash string, at time.Time) error
	// RevokeAllForUser revokes every active token of the user.
	RevokeAllForUser(ctx context.Context, userID string, at time.Time) error
}
