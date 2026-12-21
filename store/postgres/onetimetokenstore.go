package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// OneTimeTokenStore is a goauth.OneTimeTokenStore on the
// goauth_one_time_tokens table (migrations 0002 and 0004). A used token is deleted;
// a token presented to the wrong flow is left in place; expired, unused
// ones are kept until the cleanup statement in the README removes them.
type OneTimeTokenStore struct{ db *sql.DB }

var _ goauth.OneTimeTokenStore = (*OneTimeTokenStore)(nil)

// NewOneTimeTokenStore returns a OneTimeTokenStore that uses db.
func NewOneTimeTokenStore(db *sql.DB) *OneTimeTokenStore { return &OneTimeTokenStore{db: db} }

// Create implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) Create(ctx context.Context, t goauth.OneTimeToken) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO goauth_one_time_tokens (id_hash, purpose, user_id, created_at, expires_at, data)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT DO NOTHING`,
		t.IDHash, t.Purpose, t.UserID, t.CreatedAt, t.ExpiresAt, nullBytes(t.Data))
	if err != nil {
		return fmt.Errorf("postgres: create one-time token: %w", err)
	}
	return oneRow(res, errDuplicate)
}

// Consume implements goauth.OneTimeTokenStore with one DELETE ...
// RETURNING, so concurrent calls cannot both get the row.
func (s *OneTimeTokenStore) Consume(ctx context.Context, idHash, purpose string, now time.Time) (goauth.OneTimeToken, error) {
	t := goauth.OneTimeToken{IDHash: idHash, Purpose: purpose}
	err := s.db.QueryRowContext(ctx, `
		DELETE FROM goauth_one_time_tokens WHERE id_hash = $1 AND purpose = $2
		RETURNING user_id, created_at, expires_at, data`, idHash, purpose).
		Scan(&t.UserID, &t.CreatedAt, &t.ExpiresAt, &t.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.OneTimeToken{}, goauth.ErrTokenNotFound
	}
	if err != nil {
		return goauth.OneTimeToken{}, fmt.Errorf("postgres: consume one-time token: %w", err)
	}
	if !now.Before(t.ExpiresAt) {
		return goauth.OneTimeToken{}, goauth.ErrTokenNotFound
	}
	t.CreatedAt, t.ExpiresAt = t.CreatedAt.UTC(), t.ExpiresAt.UTC()
	return t, nil
}

// DeleteAllForUser implements goauth.OneTimeTokenStore.
func (s *OneTimeTokenStore) DeleteAllForUser(ctx context.Context, userID, purpose string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM goauth_one_time_tokens WHERE user_id = $1 AND purpose = $2`, userID, purpose)
	if err != nil {
		return fmt.Errorf("postgres: delete one-time tokens: %w", err)
	}
	return nil
}

// nullBytes stores empty data as NULL.
func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}
