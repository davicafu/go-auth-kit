package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// RefreshTokenStore is a goauth.RefreshTokenStore on the
// goauth_refresh_tokens table. Revoked and expired rows are kept for
// auditing; see the README for a cleanup statement.
type RefreshTokenStore struct{ db *sql.DB }

var _ goauth.RefreshTokenStore = (*RefreshTokenStore)(nil)

// NewRefreshTokenStore returns a RefreshTokenStore that uses db.
func NewRefreshTokenStore(db *sql.DB) *RefreshTokenStore { return &RefreshTokenStore{db: db} }

// Create implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Create(ctx context.Context, t goauth.RefreshToken) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO goauth_refresh_tokens (id_hash, user_id, created_at, expires_at, revoked_at, user_agent, ip)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT DO NOTHING`,
		t.IDHash, t.UserID, t.CreatedAt, t.ExpiresAt, nullTime(t.RevokedAt), t.UserAgent, t.IP)
	if err != nil {
		return fmt.Errorf("postgres: create refresh token: %w", err)
	}
	return oneRow(res, errDuplicate)
}

// Get implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) Get(ctx context.Context, idHash string) (goauth.RefreshToken, error) {
	var t goauth.RefreshToken
	var revoked *time.Time
	err := s.db.QueryRowContext(ctx, `
		SELECT id_hash, user_id, created_at, expires_at, revoked_at, user_agent, ip
		FROM goauth_refresh_tokens WHERE id_hash = $1`, idHash).
		Scan(&t.IDHash, &t.UserID, &t.CreatedAt, &t.ExpiresAt, &revoked, &t.UserAgent, &t.IP)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.RefreshToken{}, goauth.ErrTokenNotFound
	}
	if err != nil {
		return goauth.RefreshToken{}, fmt.Errorf("postgres: get refresh token: %w", err)
	}
	t.CreatedAt, t.ExpiresAt, t.RevokedAt = t.CreatedAt.UTC(), t.ExpiresAt.UTC(), fromNull(revoked)
	return t, nil
}

// Revoke implements goauth.RefreshTokenStore. Only an active token is
// updated, so the first RevokedAt is kept.
func (s *RefreshTokenStore) Revoke(ctx context.Context, idHash string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE goauth_refresh_tokens SET revoked_at = $2
		WHERE id_hash = $1 AND revoked_at IS NULL`, idHash, at)
	if err != nil {
		return fmt.Errorf("postgres: revoke refresh token: %w", err)
	}
	return nil
}

// RevokeAllForUser implements goauth.RefreshTokenStore.
func (s *RefreshTokenStore) RevokeAllForUser(ctx context.Context, userID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE goauth_refresh_tokens SET revoked_at = $2
		WHERE user_id = $1 AND revoked_at IS NULL`, userID, at)
	if err != nil {
		return fmt.Errorf("postgres: revoke user refresh tokens: %w", err)
	}
	return nil
}
