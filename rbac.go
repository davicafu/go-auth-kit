package goauth

import (
	"context"
	"fmt"
	"net/http"
	"slices"
)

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

func (a *Auth) configureRBAC(cfg Config) error {
	if (cfg.Roles == nil) != (cfg.RolePermissions == nil) {
		return fmt.Errorf("%w: set Roles and RolePermissions together", ErrInvalidConfig)
	}
	a.roles = cfg.Roles
	a.rolePerms = make(map[string]map[string]struct{}, len(cfg.RolePermissions))
	for role, perms := range cfg.RolePermissions {
		if role == "" {
			return fmt.Errorf("%w: RolePermissions has an empty role name", ErrInvalidConfig)
		}
		set := make(map[string]struct{}, len(perms))
		for _, p := range perms {
			if p == "" {
				return fmt.Errorf("%w: role %q has an empty permission name", ErrInvalidConfig, role)
			}
			set[p] = struct{}{}
		}
		a.rolePerms[role] = set
	}
	return nil
}

// AssignRole gives a declared role to an existing user. It returns
// ErrUnknownRole for a role not in Config.RolePermissions and
// ErrUserNotFound for an unknown user.
//
// With StrategyCookie the change applies from the user's next request.
// With StrategyJWT roles are signed into the access token at login and
// refresh, so an already issued token keeps its old roles until it
// expires (JWTConfig.AccessTTL).
func (a *Auth) AssignRole(ctx context.Context, userID, role string) error {
	if _, ok := a.rolePerms[role]; !ok {
		return fmt.Errorf("%w: %q", ErrUnknownRole, role)
	}
	if _, err := a.users.GetByID(ctx, userID); err != nil {
		return err
	}
	return a.roles.Assign(ctx, userID, role)
}

// UnassignRole takes a declared role from a user. It returns
// ErrUnknownRole for a role not in Config.RolePermissions. When the change
// takes effect is described in AssignRole.
func (a *Auth) UnassignRole(ctx context.Context, userID, role string) error {
	if _, ok := a.rolePerms[role]; !ok {
		return fmt.Errorf("%w: %q", ErrUnknownRole, role)
	}
	return a.roles.Unassign(ctx, userID, role)
}

// userRoles returns the declared roles the user holds. With RBAC off it
// returns none.
func (a *Auth) userRoles(ctx context.Context, userID string) ([]string, error) {
	if a.roles == nil {
		return nil, nil
	}
	roles, err := a.roles.Roles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("goauth: load roles: %w", err)
	}
	return a.declaredRoles(roles), nil
}

// declaredRoles drops roles that Config.RolePermissions no longer declares,
// so a stale stored assignment or token claim grants nothing. The result is
// sorted and has no duplicates.
func (a *Auth) declaredRoles(roles []string) []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if _, ok := a.rolePerms[r]; ok {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Can reports whether the identity in ctx (see Authenticate) holds a role
// that grants permission. Without an identity it returns false.
func (a *Auth) Can(ctx context.Context, permission string) bool {
	id, ok := identityFrom(ctx)
	return ok && a.grants(id.Roles, permission)
}

func (a *Auth) grants(roles []string, permission string) bool {
	for _, r := range roles {
		if _, ok := a.rolePerms[r][permission]; ok {
			return true
		}
	}
	return false
}

func hasRole(id Identity, role string) bool { return slices.Contains(id.Roles, role) }

func (a *Auth) hasPermission(id Identity, perm string) bool { return a.grants(id.Roles, perm) }

// RequireRole returns middleware that lets a request through only if the
// user holds at least one of the roles. Mount it inside Authenticate: a
// request without an identity gets 401, and a denied one gets 403.
//
// It panics if roles is empty or names a role not in
// Config.RolePermissions, because a typo would otherwise deny everyone.
func (a *Auth) RequireRole(roles ...string) func(http.Handler) http.Handler {
	roles = slices.Clone(roles)
	a.mustDeclareRoles("RequireRole", roles)
	return a.require("role", roles, false, hasRole)
}

// RequireAllRoles is RequireRole, but the user must hold every role.
func (a *Auth) RequireAllRoles(roles ...string) func(http.Handler) http.Handler {
	roles = slices.Clone(roles)
	a.mustDeclareRoles("RequireAllRoles", roles)
	return a.require("role", roles, true, hasRole)
}

// RequirePermission returns middleware that lets a request through only if
// one of the user's roles grants at least one of the permissions. Mount it
// inside Authenticate: a request without an identity gets 401, and a
// denied one gets 403.
//
// It panics if perms is empty or names a permission no role grants,
// because a typo would otherwise deny everyone.
func (a *Auth) RequirePermission(perms ...string) func(http.Handler) http.Handler {
	perms = slices.Clone(perms)
	a.mustDeclarePermissions("RequirePermission", perms)
	return a.require("permission", perms, false, a.hasPermission)
}

// RequireAllPermissions is RequirePermission, but the user must have every permission.
func (a *Auth) RequireAllPermissions(perms ...string) func(http.Handler) http.Handler {
	perms = slices.Clone(perms)
	a.mustDeclarePermissions("RequireAllPermissions", perms)
	return a.require("permission", perms, true, a.hasPermission)
}

// require builds the middleware. names must be owned by the caller (a
// copy), so later changes to the caller's slice cannot change the check.
func (a *Auth) require(kind string, names []string, all bool, has func(Identity, string) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, ok := identityFrom(r.Context())
			if !ok {
				writeError(w, http.StatusUnauthorized, "unauthenticated")
				return
			}
			matches := func(name string) bool { return has(id, name) }
			allowed := slices.ContainsFunc(names, matches)
			if all {
				allowed = !slices.ContainsFunc(names, func(n string) bool { return !matches(n) })
			}
			if !allowed {
				// Until the AuditSink (M5), denials are logged.
				a.logger.WarnContext(r.Context(), "goauth: access denied", "user_id", id.UserID,
					"method", r.Method, "path", r.URL.Path, "required_"+kind, names)
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (a *Auth) mustDeclareRoles(fn string, roles []string) {
	if len(roles) == 0 {
		panic("goauth: " + fn + " needs at least one role")
	}
	for _, r := range roles {
		if _, ok := a.rolePerms[r]; !ok {
			panic(fmt.Sprintf("goauth: %s: role %q is not in Config.RolePermissions", fn, r))
		}
	}
}

func (a *Auth) mustDeclarePermissions(fn string, perms []string) {
	if len(perms) == 0 {
		panic("goauth: " + fn + " needs at least one permission")
	}
	for _, p := range perms {
		granted := false
		for _, set := range a.rolePerms {
			if _, ok := set[p]; ok {
				granted = true
				break
			}
		}
		if !granted {
			panic(fmt.Sprintf("goauth: %s: no role in Config.RolePermissions grants %q", fn, p))
		}
	}
}

// permissions returns the sorted union of the permissions the roles grant.
func (a *Auth) permissions(roles []string) []string {
	out := []string{}
	for _, r := range roles {
		for p := range a.rolePerms[r] {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
