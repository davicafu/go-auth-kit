package postgres

import (
	"context"
	"database/sql"
	"fmt"

	goauth "github.com/davicafu/go-auth-kit"
)

// RoleStore is a goauth.RoleStore on the goauth_user_roles table.
type RoleStore struct{ db *sql.DB }

var _ goauth.RoleStore = (*RoleStore)(nil)

// NewRoleStore returns a RoleStore that uses db.
func NewRoleStore(db *sql.DB) *RoleStore { return &RoleStore{db: db} }

// Roles implements goauth.RoleStore.
func (s *RoleStore) Roles(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT role FROM goauth_user_roles WHERE user_id = $1`, userID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list roles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	roles := []string{}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, fmt.Errorf("postgres: scan role: %w", err)
		}
		roles = append(roles, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: list roles: %w", err)
	}
	return roles, nil
}

// Assign implements goauth.RoleStore.
func (s *RoleStore) Assign(ctx context.Context, userID, role string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO goauth_user_roles (user_id, role) VALUES ($1, $2)
		ON CONFLICT DO NOTHING`, userID, role)
	if err != nil {
		return fmt.Errorf("postgres: assign role: %w", err)
	}
	return nil
}

// Unassign implements goauth.RoleStore.
func (s *RoleStore) Unassign(ctx context.Context, userID, role string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM goauth_user_roles WHERE user_id = $1 AND role = $2`, userID, role)
	if err != nil {
		return fmt.Errorf("postgres: unassign role: %w", err)
	}
	return nil
}
