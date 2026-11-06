// Package goauth is a reusable authentication module for Go backends.
//
// M1 scope: managed-mode registration and login by email and password,
// with pluggable user storage and password hashing.
package goauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// DefaultMinPasswordLength is used when Config.Password.MinLength is zero.
const DefaultMinPasswordLength = 8

const maxEmailLength = 254

// Config configures an Auth. Only Users is required; every other field
// has a production-safe default.
type Config struct {
	// Users stores accounts in managed mode. Required.
	Users UserStore
	// Hasher overrides the default bcrypt hasher. When set,
	// Password.BcryptCost must be zero.
	Hasher PasswordHasher
	// Password configures hashing and the password policy.
	Password PasswordConfig
}

// PasswordConfig configures password hashing and policy.
type PasswordConfig struct {
	// BcryptCost of the default hasher. Zero means DefaultBcryptCost.
	BcryptCost int
	// MinLength in characters. Zero means DefaultMinPasswordLength.
	// With the default bcrypt hasher it cannot exceed 72.
	MinLength int
	// Check is an optional extra policy, for example a breach check.
	// A non-nil error rejects the password with ErrPasswordRejected.
	Check func(ctx context.Context, password string) error
}

// Auth is the entry point of the module. It is safe for concurrent use.
type Auth struct {
	users     UserStore
	hasher    PasswordHasher
	minLength int
	check     func(ctx context.Context, password string) error
	// dummyHash is compared against when the email is unknown, so failed
	// logins take the same time whether or not the account exists.
	dummyHash string
	now       func() time.Time
}

// New validates cfg and returns an Auth. It returns an error wrapping
// ErrInvalidConfig if cfg is incomplete or unsafe.
func New(cfg Config) (*Auth, error) {
	if cfg.Users == nil {
		return nil, fmt.Errorf("%w: Users store is required", ErrInvalidConfig)
	}

	minLength := cfg.Password.MinLength
	switch {
	case minLength == 0:
		minLength = DefaultMinPasswordLength
	case minLength < 0:
		return nil, fmt.Errorf("%w: Password.MinLength %d is negative", ErrInvalidConfig, minLength)
	case cfg.Hasher == nil && minLength > maxPasswordBytes:
		// The default bcrypt hasher cannot accept more than 72 bytes, so a
		// higher minimum would reject every password.
		return nil, fmt.Errorf("%w: Password.MinLength %d exceeds bcrypt's %d-byte limit",
			ErrInvalidConfig, minLength, maxPasswordBytes)
	}

	hasher := cfg.Hasher
	if hasher != nil && cfg.Password.BcryptCost != 0 {
		return nil, fmt.Errorf("%w: set either Hasher or Password.BcryptCost, not both", ErrInvalidConfig)
	}
	if hasher == nil {
		cost := cfg.Password.BcryptCost
		if cost == 0 {
			cost = DefaultBcryptCost
		}
		var err error
		if hasher, err = NewBcryptHasher(cost); err != nil {
			return nil, err
		}
	}

	dummyHash, err := hasher.Hash(context.Background(), rand.Text())
	if err != nil {
		return nil, fmt.Errorf("goauth: create dummy hash: %w", err)
	}

	return &Auth{
		users:     cfg.Users,
		hasher:    hasher,
		minLength: minLength,
		check:     cfg.Password.Check,
		dummyHash: dummyHash,
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// Register creates a managed-mode account. It returns ErrInvalidEmail,
// ErrPasswordTooShort, ErrPasswordTooLong (from the hasher),
// ErrPasswordRejected or ErrEmailTaken for invalid input.
func (a *Auth) Register(ctx context.Context, email, password string) (Identity, error) {
	password = normalizePassword(password)
	email, err := normalizeEmail(email)
	if err != nil {
		return Identity{}, err
	}
	if err := a.validatePassword(ctx, password); err != nil {
		return Identity{}, err
	}

	hash, err := a.hasher.Hash(ctx, password)
	if err != nil {
		return Identity{}, fmt.Errorf("goauth: hash password: %w", err)
	}
	now := a.now()
	u := User{ID: rand.Text(), Email: email, PasswordHash: hash, CreatedAt: now, UpdatedAt: now}
	if err := a.users.Create(ctx, u); err != nil {
		if errors.Is(err, ErrEmailTaken) {
			return Identity{}, ErrEmailTaken
		}
		return Identity{}, fmt.Errorf("goauth: create user: %w", err)
	}
	return Identity{UserID: u.ID, Email: u.Email}, nil
}

// Login verifies an email and password. Every credential failure (unknown
// email, wrong password, disabled account, malformed input) returns
// exactly ErrInvalidCredentials. An unusable stored hash (for example an
// account without a password) counts as a credential failure. Other errors
// come from the store.
//
// When the stored hash uses outdated parameters it is replaced
// transparently; a failure to store the new hash does not fail the login.
func (a *Auth) Login(ctx context.Context, email, password string) (Identity, error) {
	password = normalizePassword(password)
	email, err := normalizeEmail(email)
	if err != nil {
		a.compareDummy(ctx, password)
		return Identity{}, ErrInvalidCredentials
	}

	u, err := a.users.GetByEmail(ctx, email)
	if errors.Is(err, ErrUserNotFound) {
		a.compareDummy(ctx, password)
		return Identity{}, ErrInvalidCredentials
	}
	if err != nil {
		return Identity{}, fmt.Errorf("goauth: load user: %w", err)
	}

	ok, err := a.hasher.Verify(ctx, u.PasswordHash, password)
	if err != nil {
		// The hash is empty or corrupted. Fail closed with the generic error
		// so the response does not reveal that the account exists, and pay
		// for a comparison so the timing does not either.
		// TODO(M5): report the unusable hash through the AuditSink.
		a.compareDummy(ctx, password)
		return Identity{}, ErrInvalidCredentials
	}
	if !ok || u.Disabled() {
		return Identity{}, ErrInvalidCredentials
	}

	if a.hasher.NeedsRehash(u.PasswordHash) {
		// Best effort: the credentials are already verified, and failing
		// the login because the upgrade could not be stored would turn a
		// storage hiccup into an outage. The upgrade is retried on the next
		// login. TODO(M5): report the failure through the AuditSink.
		// The store only writes if the hash is still the one verified here,
		// so a concurrent password change is never overwritten.
		if hash, err := a.hasher.Hash(ctx, password); err == nil {
			_ = a.users.UpdatePasswordHash(ctx, u.ID, u.PasswordHash, hash, a.now())
		}
	}
	return Identity{UserID: u.ID, Email: u.Email}, nil
}

func (a *Auth) compareDummy(ctx context.Context, password string) {
	_, _ = a.hasher.Verify(ctx, a.dummyHash, password)
}

func (a *Auth) validatePassword(ctx context.Context, password string) error {
	if utf8.RuneCountInString(password) < a.minLength {
		return ErrPasswordTooShort
	}
	if a.check != nil {
		if err := a.check(ctx, password); err != nil {
			return fmt.Errorf("%w: %w", ErrPasswordRejected, err)
		}
	}
	return nil
}

// normalizePassword applies Unicode NFKC so the same visible password
// typed on different systems (for example a precomposed "ñ" versus "n" plus
// a combining tilde) produces the same bytes. Length checks and hashing run
// on the normalized form. Changing this invalidates every stored hash.
func normalizePassword(password string) string {
	return norm.NFKC.String(password)
}

// normalizeEmail trims and lower-cases email and accepts only a bare
// address ("ada@example.com", not "Ada <ada@example.com>").
func normalizeEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > maxEmailLength {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return "", ErrInvalidEmail
	}
	return email, nil
}
