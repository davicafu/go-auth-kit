package postgres

import (
	"context"
	"database/sql"
	"fmt"

	goauth "github.com/davicafu/go-auth-kit"
)

// PasskeyStore is a goauth.PasskeyStore on the goauth_passkeys table
// (migration 0004).
type PasskeyStore struct{ db *sql.DB }

var _ goauth.PasskeyStore = (*PasskeyStore)(nil)

// NewPasskeyStore returns a PasskeyStore that uses db.
func NewPasskeyStore(db *sql.DB) *PasskeyStore { return &PasskeyStore{db: db} }

// Create implements goauth.PasskeyStore. The primary key makes a
// duplicate insert a no-op, which is reported as ErrPasskeyExists.
func (s *PasskeyStore) Create(ctx context.Context, p goauth.Passkey) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO goauth_passkeys (id, user_id, data, created_at, last_used_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT DO NOTHING`,
		p.ID, p.UserID, p.Data, p.CreatedAt, nullTime(p.LastUsedAt))
	if err != nil {
		return fmt.Errorf("postgres: create passkey: %w", err)
	}
	return oneRow(res, goauth.ErrPasskeyExists)
}

// ListForUser implements goauth.PasskeyStore.
func (s *PasskeyStore) ListForUser(ctx context.Context, userID string) ([]goauth.Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, data, created_at, last_used_at FROM goauth_passkeys
		WHERE user_id = $1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list passkeys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []goauth.Passkey
	for rows.Next() {
		p := goauth.Passkey{UserID: userID}
		var used sql.NullTime
		if err := rows.Scan(&p.ID, &p.Data, &p.CreatedAt, &used); err != nil {
			return nil, fmt.Errorf("postgres: scan passkey: %w", err)
		}
		p.CreatedAt = p.CreatedAt.UTC()
		if used.Valid {
			p.LastUsedAt = used.Time.UTC()
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: list passkeys: %w", err)
	}
	return out, nil
}

// Update implements goauth.PasskeyStore.
func (s *PasskeyStore) Update(ctx context.Context, p goauth.Passkey, prevData []byte) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE goauth_passkeys SET data = $3, last_used_at = $4
		WHERE id = $1 AND user_id = $2 AND data = $5`,
		p.ID, p.UserID, p.Data, nullTime(p.LastUsedAt), prevData)
	if err != nil {
		return fmt.Errorf("postgres: update passkey: %w", err)
	}
	return oneRow(res, goauth.ErrPasskeyNotFound)
}

// Delete implements goauth.PasskeyStore.
func (s *PasskeyStore) Delete(ctx context.Context, userID string, id []byte) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM goauth_passkeys WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return fmt.Errorf("postgres: delete passkey: %w", err)
	}
	return oneRow(res, goauth.ErrPasskeyNotFound)
}

// DeleteAllForUser implements goauth.PasskeyStore.
func (s *PasskeyStore) DeleteAllForUser(ctx context.Context, userID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM goauth_passkeys WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("postgres: delete passkeys: %w", err)
	}
	return nil
}
