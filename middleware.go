package goauth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
)

var errUnauthenticated = errors.New("goauth: unauthenticated")

type identityKey struct{}

// FromContext returns the identity that Authenticate stored in ctx. The
// Roles slice is a copy, so changing it does not change later role checks.
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := identityFrom(ctx)
	id.Roles = slices.Clone(id.Roles)
	return id, ok
}

func identityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// Authenticate requires an authenticated request under the configured
// strategy, stores the Identity in the request context (see FromContext)
// and calls next. Unauthenticated requests get 401. With StrategyCookie
// it also rejects cross-origin state-changing requests (CSRF) with 403.
func (a *Auth) Authenticate(next http.Handler) http.Handler {
	h := a.requireIdentity(next)
	if a.csrf != nil {
		h = a.csrf.Handler(h)
	}
	return h
}

func (a *Auth) requireIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := a.identify(r)
		switch {
		case errors.Is(err, errUnauthenticated):
			if a.strategy == StrategyJWT {
				w.Header().Set("WWW-Authenticate", `Bearer realm="goauth"`)
			}
			writeError(w, http.StatusUnauthorized, "unauthenticated")
		case err != nil:
			a.internalError(w, r, "authenticate request", err)
		default:
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
		}
	})
}

// identify returns errUnauthenticated for any missing or invalid
// credential, and other errors only for store failures (fail closed).
func (a *Auth) identify(r *http.Request) (Identity, error) {
	if a.strategy == StrategyJWT {
		raw, ok := bearerToken(r)
		if !ok {
			return Identity{}, errUnauthenticated
		}
		id, err := a.jwt.verify(raw, a.now())
		if err != nil {
			return Identity{}, errUnauthenticated
		}
		id.Roles = a.declaredRoles(id.Roles)
		return id, nil
	}
	return a.identifySession(r)
}

func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}

func (a *Auth) identifySession(r *http.Request) (Identity, error) {
	c, err := r.Cookie(a.cookie.Name)
	if err != nil || c.Value == "" {
		return Identity{}, errUnauthenticated
	}
	ctx := r.Context()
	hash := hashToken(c.Value)
	s, err := a.sessions.Get(ctx, hash)
	if errors.Is(err, ErrTokenNotFound) {
		return Identity{}, errUnauthenticated
	}
	if err != nil {
		return Identity{}, err
	}

	now := a.now()
	idle := a.cookie.IdleTimeout
	if !now.Before(s.ExpiresAt) || (idle > 0 && now.Sub(s.LastSeenAt) >= idle) {
		a.dropSession(ctx, hash)
		return Identity{}, errUnauthenticated
	}

	u, err := a.users.GetByID(ctx, s.UserID)
	if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
		a.dropSession(ctx, hash)
		return Identity{}, errUnauthenticated
	}
	if err != nil {
		return Identity{}, err
	}

	if idle > 0 && now.Sub(s.LastSeenAt) >= min(touchInterval, idle/2) {
		if err := a.sessions.Touch(ctx, hash, now); err != nil {
			// The request is authenticated; a failed touch only shortens
			// the session's idle window.
			a.logger.WarnContext(ctx, "goauth: touch session", "user_id", u.ID, "err", err)
		}
	}
	roles, err := a.userRoles(ctx, u.ID)
	if err != nil {
		return Identity{}, err
	}
	return Identity{UserID: u.ID, Email: u.Email, Roles: roles, issuedAt: s.CreatedAt}, nil
}

func (a *Auth) dropSession(ctx context.Context, hash string) {
	if err := a.sessions.Delete(ctx, hash); err != nil {
		a.logger.WarnContext(ctx, "goauth: delete expired session", "err", err)
	}
}
