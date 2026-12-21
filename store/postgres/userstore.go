package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// UserStore is a goauth.UserStore on the goauth_users table.
type UserStore struct{ db *sql.DB }

var _ goauth.UserStore = (*UserStore)(nil)

// NewUserStore returns a UserStore that uses db.
func NewUserStore(db *sql.DB) *UserStore { return &UserStore{db: db} }

// Create implements goauth.UserStore. Conflicts are detected with ON
// CONFLICT DO NOTHING, so no driver-specific error types are needed; a
// concurrent insert of the same email waits for the other transaction and
// then reports ErrEmailTaken.
func (s *UserStore) Create(ctx context.Context, u goauth.User) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO goauth_users (id, email, password_hash, created_at, updated_at, disabled_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT DO NOTHING`,
		u.ID, u.Email, u.PasswordHash, u.CreatedAt, u.UpdatedAt, nullTime(u.DisabledAt))
	if err != nil {
		return fmt.Errorf("postgres: create user: %w", err)
	}
	if n, err := rowsAffected(res); err != nil || n == 1 {
		return err
	}
	var taken bool
	err = s.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM goauth_users WHERE email = $1)`, u.Email).Scan(&taken)
	switch {
	case err != nil:
		return fmt.Errorf("postgres: create user: %w", err)
	case taken:
		return goauth.ErrEmailTaken
	default:
		return fmt.Errorf("%w: user ID %q", errDuplicate, u.ID)
	}
}

const userColumns = `id, email, password_hash, created_at, updated_at, disabled_at`

// GetByEmail implements goauth.UserStore.
func (s *UserStore) GetByEmail(ctx context.Context, email string) (goauth.User, error) {
	return s.get(ctx, `SELECT `+userColumns+` FROM goauth_users WHERE email = $1`, email)
}

// GetByID implements goauth.UserStore.
func (s *UserStore) GetByID(ctx context.Context, id string) (goauth.User, error) {
	return s.get(ctx, `SELECT `+userColumns+` FROM goauth_users WHERE id = $1`, id)
}

func (s *UserStore) get(ctx context.Context, query, arg string) (goauth.User, error) {
	var u goauth.User
	var disabled *time.Time
	err := s.db.QueryRowContext(ctx, query, arg).
		Scan(&u.ID, &u.Email, &u.PasswordHash, &u.CreatedAt, &u.UpdatedAt, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.User{}, goauth.ErrUserNotFound
	}
	if err != nil {
		return goauth.User{}, fmt.Errorf("postgres: get user: %w", err)
	}
	u.CreatedAt, u.UpdatedAt, u.DisabledAt = u.CreatedAt.UTC(), u.UpdatedAt.UTC(), fromNull(disabled)
	return u, nil
}

// UpdatePasswordHash implements goauth.UserStore as a compare-and-swap on
// the stored hash.
func (s *UserStore) UpdatePasswordHash(ctx context.Context, id, oldHash, newHash string, updatedAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE goauth_users SET password_hash = $3, updated_at = $4
		WHERE id = $1 AND password_hash = $2`, id, oldHash, newHash, updatedAt)
	if err != nil {
		return fmt.Errorf("postgres: update password hash: %w", err)
	}
	if n, err := rowsAffected(res); err != nil || n == 1 {
		return err
	}
	var exists bool
	err = s.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM goauth_users WHERE id = $1)`, id).Scan(&exists)
	switch {
	case err != nil:
		return fmt.Errorf("postgres: update password hash: %w", err)
	case exists:
		return goauth.ErrPasswordHashChanged
	default:
		return goauth.ErrUserNotFound
	}
}
