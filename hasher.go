package goauth

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

// DefaultBcryptCost is the bcrypt cost used when Config.Password.BcryptCost is zero.
const DefaultBcryptCost = 12

// maxPasswordBytes is bcrypt's input limit; longer inputs are rejected.
const maxPasswordBytes = 72

// PasswordHasher hashes and verifies passwords. It is a port so the
// algorithm can be migrated (for example to argon2id) without changing
// callers. Input limits (such as bcrypt's 72 bytes) are the hasher's
// responsibility: Hash rejects inputs it cannot represent exactly.
type PasswordHasher interface {
	// Hash returns an encoded hash of password.
	Hash(ctx context.Context, password string) (string, error)
	// Verify reports whether password matches hash. A mismatch returns
	// false and a nil error; a non-nil error means the hash is unusable.
	Verify(ctx context.Context, hash, password string) (bool, error)
	// NeedsRehash reports whether hash was produced with different
	// parameters than the hasher's current ones.
	NeedsRehash(hash string) bool
}

type bcryptHasher struct {
	cost int
}

// NewBcryptHasher returns a PasswordHasher using bcrypt with the given cost.
// The cost must be between bcrypt.MinCost (4) and bcrypt.MaxCost (31).
func NewBcryptHasher(cost int) (PasswordHasher, error) {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return nil, fmt.Errorf("%w: bcrypt cost %d outside [%d, %d]",
			ErrInvalidConfig, cost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	return bcryptHasher{cost: cost}, nil
}

func (h bcryptHasher) Hash(_ context.Context, password string) (string, error) {
	if len(password) > maxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", fmt.Errorf("goauth: bcrypt hash: %w", err)
	}
	return string(hash), nil
}

func (h bcryptHasher) Verify(_ context.Context, hash, password string) (bool, error) {
	// Hash never accepts more than 72 bytes, so a longer input cannot
	// match; checking here prevents bcrypt from comparing a truncated prefix.
	if len(password) > maxPasswordBytes {
		return false, nil
	}
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
		return false, nil
	default:
		return false, fmt.Errorf("goauth: bcrypt verify: %w", err)
	}
}

func (h bcryptHasher) NeedsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	return err != nil || cost != h.cost
}
