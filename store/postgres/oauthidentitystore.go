package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	goauth "github.com/davicafu/go-auth-kit"
)

// OAuthIdentityStore is a goauth.OAuthIdentityStore on the
// goauth_oauth_identities table (migration 0003).
type OAuthIdentityStore struct{ db *sql.DB }

var _ goauth.OAuthIdentityStore = (*OAuthIdentityStore)(nil)

// NewOAuthIdentityStore returns an OAuthIdentityStore that uses db.
func NewOAuthIdentityStore(db *sql.DB) *OAuthIdentityStore { return &OAuthIdentityStore{db: db} }

// Create implements goauth.OAuthIdentityStore. The primary key makes a
// duplicate insert a no-op, which is reported as ErrIdentityTaken.
func (s *OAuthIdentityStore) Create(ctx context.Context, i goauth.OAuthIdentity) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO goauth_oauth_identities (provider, subject, user_id, created_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT DO NOTHING`,
		i.Provider, i.Subject, i.UserID, i.CreatedAt)
	if err != nil {
		return fmt.Errorf("postgres: create oauth identity: %w", err)
	}
	return oneRow(res, goauth.ErrIdentityTaken)
}

// DeleteAllForUser implements goauth.OAuthIdentityStore.
func (s *OAuthIdentityStore) DeleteAllForUser(ctx context.Context, userID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM goauth_oauth_identities WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("postgres: delete oauth identities: %w", err)
	}
	return nil
}

// Get implements goauth.OAuthIdentityStore.
func (s *OAuthIdentityStore) Get(ctx context.Context, provider, subject string) (goauth.OAuthIdentity, error) {
	i := goauth.OAuthIdentity{Provider: provider, Subject: subject}
	err := s.db.QueryRowContext(ctx, `
		SELECT user_id, created_at FROM goauth_oauth_identities
		WHERE provider = $1 AND subject = $2`, provider, subject).Scan(&i.UserID, &i.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.OAuthIdentity{}, goauth.ErrIdentityNotFound
	}
	if err != nil {
		return goauth.OAuthIdentity{}, fmt.Errorf("postgres: get oauth identity: %w", err)
	}
	i.CreatedAt = i.CreatedAt.UTC()
	return i, nil
}
