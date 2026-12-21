package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// SessionStore is a goauth.SessionStore on the goauth_sessions table.
// Expired rows are not deleted automatically; see the README for a
// cleanup statement to run periodically.
type SessionStore struct{ db *sql.DB }

var _ goauth.SessionStore = (*SessionStore)(nil)

// NewSessionStore returns a SessionStore that uses db.
func NewSessionStore(db *sql.DB) *SessionStore { return &SessionStore{db: db} }

// Create implements goauth.SessionStore.
func (s *SessionStore) Create(ctx context.Context, sess goauth.Session) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO goauth_sessions (id_hash, user_id, created_at, expires_at, last_seen_at, user_agent, ip)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT DO NOTHING`,
		sess.IDHash, sess.UserID, sess.CreatedAt, sess.ExpiresAt, sess.LastSeenAt, sess.UserAgent, sess.IP)
	if err != nil {
		return fmt.Errorf("postgres: create session: %w", err)
	}
	return oneRow(res, errDuplicate)
}

// Get implements goauth.SessionStore.
func (s *SessionStore) Get(ctx context.Context, idHash string) (goauth.Session, error) {
	var sess goauth.Session
	err := s.db.QueryRowContext(ctx, `
		SELECT id_hash, user_id, created_at, expires_at, last_seen_at, user_agent, ip
		FROM goauth_sessions WHERE id_hash = $1`, idHash).
		Scan(&sess.IDHash, &sess.UserID, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeenAt, &sess.UserAgent, &sess.IP)
	if errors.Is(err, sql.ErrNoRows) {
		return goauth.Session{}, goauth.ErrTokenNotFound
	}
	if err != nil {
		return goauth.Session{}, fmt.Errorf("postgres: get session: %w", err)
	}
	sess.CreatedAt, sess.ExpiresAt, sess.LastSeenAt = sess.CreatedAt.UTC(), sess.ExpiresAt.UTC(), sess.LastSeenAt.UTC()
	return sess, nil
}

// Touch implements goauth.SessionStore.
func (s *SessionStore) Touch(ctx context.Context, idHash string, lastSeenAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE goauth_sessions SET last_seen_at = $2 WHERE id_hash = $1`, idHash, lastSeenAt)
	if err != nil {
		return fmt.Errorf("postgres: touch session: %w", err)
	}
	return oneRow(res, goauth.ErrTokenNotFound)
}

// Delete implements goauth.SessionStore.
func (s *SessionStore) Delete(ctx context.Context, idHash string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM goauth_sessions WHERE id_hash = $1`, idHash); err != nil {
		return fmt.Errorf("postgres: delete session: %w", err)
	}
	return nil
}

// DeleteAllForUser implements goauth.SessionStore.
func (s *SessionStore) DeleteAllForUser(ctx context.Context, userID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM goauth_sessions WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("postgres: delete user sessions: %w", err)
	}
	return nil
}

// oneRow returns notFound unless the statement changed exactly one row.
func oneRow(res sql.Result, notFound error) error {
	n, err := rowsAffected(res)
	if err != nil {
		return err
	}
	if n != 1 {
		return notFound
	}
	return nil
}

func rowsAffected(res sql.Result) (int64, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("postgres: rows affected: %w", err)
	}
	return n, nil
}
