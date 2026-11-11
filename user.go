package goauth

import (
	"context"
	"time"
)

// User is the record a UserStore persists in managed mode.
type User struct {
	ID           string
	Email        string // normalized: trimmed and lower-cased
	PasswordHash string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DisabledAt   time.Time // zero means the account is enabled
}

// Disabled reports whether the account has been disabled.
func (u User) Disabled() bool { return !u.DisabledAt.IsZero() }

// UserStore persists users in managed mode. Implementations must be safe
// for concurrent use. Emails are compared exactly; normalization is done
// by the caller.
type UserStore interface {
	// Create stores u. It returns ErrEmailTaken if a user with the same
	// email exists, including under concurrent calls, and a non-nil error
	// if a user with the same ID exists. On error nothing is stored.
	Create(ctx context.Context, u User) error
	// GetByEmail returns the user with that email, or ErrUserNotFound.
	GetByEmail(ctx context.Context, email string) (User, error)
	// GetByID returns the user with that ID, or ErrUserNotFound.
	GetByID(ctx context.Context, id string) (User, error)
	// UpdatePasswordHash replaces the password hash and UpdatedAt of the
	// user with that ID, leaving every other field untouched, only if the
	// stored hash still equals oldHash (compare-and-swap). It returns
	// ErrPasswordHashChanged if it does not, and ErrUserNotFound if there
	// is no such user.
	UpdatePasswordHash(ctx context.Context, id, oldHash, newHash string, updatedAt time.Time) error
}

// Identity is what callers get after a successful register or login.
// It never carries credentials.
type Identity struct {
	UserID string
	Email  string
	// Roles are the user's roles declared in Config.RolePermissions,
	// sorted. Authenticate fills it; Register and Login leave it empty.
	Roles []string
	// issuedAt is when the credential behind the identity was issued: the
	// session's creation or the access token's iat. Zero outside a request.
	issuedAt time.Time
}
