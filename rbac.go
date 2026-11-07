package goauth

import "context"

// RoleStore persists which roles each user holds. What each role is
// allowed to do is Config.RolePermissions, defined in code. Implementations
// must be safe for concurrent use.
type RoleStore interface {
	// Roles returns the roles of the user, in no particular order. A user
	// without roles, or an unknown user, gets an empty list and no error.
	Roles(ctx context.Context, userID string) ([]string, error)
	// Assign gives the role to the user. Assigning a held role is not an error.
	Assign(ctx context.Context, userID, role string) error
	// Unassign takes the role from the user. Removing a role the user does
	// not hold is not an error.
	Unassign(ctx context.Context, userID, role string) error
}
