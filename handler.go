package goauth

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"
)

const (
	maxBodyBytes     = 64 << 10
	maxUserAgentSize = 512
)

// Handler serves the authentication endpoints. Mount it under a prefix
// with http.StripPrefix, for example:
//
//	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
//
// Endpoints: POST /register, /login, /logout, /logout-all, GET /me (identity,
// roles and permissions) and, with StrategyJWT, POST /refresh. Responses are JSON and never cached.
func (a *Auth) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", a.handleRegister)
	mux.HandleFunc("POST /login", a.handleLogin)
	mux.HandleFunc("POST /logout", a.handleLogout)
	mux.Handle("POST /logout-all", a.requireIdentity(http.HandlerFunc(a.handleLogoutAll)))
	mux.Handle("GET /me", a.requireIdentity(http.HandlerFunc(a.handleMe)))
	if a.strategy == StrategyJWT {
		mux.HandleFunc("POST /refresh", a.handleRefresh)
	}

	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
	if a.csrf != nil {
		h = a.csrf.Handler(h)
	}
	return h
}

type credentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type identityResponse struct {
	UserID string `json:"user_id"`
	Email  string `json:"email"`
}

type meResponse struct {
	UserID      string   `json:"user_id"`
	Email       string   `json:"email"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

func (a *Auth) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !a.allow(w, r, "register:ip:"+a.clientIP(r), a.limits.RegisterPerIP) {
		return
	}
	var req credentialsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	id, err := a.Register(r.Context(), req.Email, req.Password)
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, identityResponse{UserID: id.UserID, Email: id.Email})
	case errors.Is(err, ErrInvalidEmail):
		writeError(w, http.StatusBadRequest, "invalid_email")
	case errors.Is(err, ErrPasswordTooShort):
		writeError(w, http.StatusBadRequest, "password_too_short")
	case errors.Is(err, ErrPasswordTooLong):
		writeError(w, http.StatusBadRequest, "password_too_long")
	case errors.Is(err, ErrPasswordRejected):
		writeError(w, http.StatusBadRequest, "password_rejected")
	case errors.Is(err, ErrEmailTaken):
		writeError(w, http.StatusConflict, "email_taken")
	default:
		a.internalError(w, r, "register", err)
	}
}

func (a *Auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !a.allow(w, r, "login:ip:"+a.clientIP(r), a.limits.LoginPerIP) {
		return
	}
	var req credentialsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// The email is hashed so a shared limiter (Redis) holds no addresses.
	// Malformed emails cannot log in, so they are limited by IP only.
	if email, err := normalizeEmail(req.Email); err == nil &&
		!a.allow(w, r, "login:email:"+hashToken(email), a.limits.LoginPerEmail) {
		return
	}
	id, err := a.Login(r.Context(), req.Email, req.Password)
	if errors.Is(err, ErrInvalidCredentials) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err != nil {
		a.internalError(w, r, "login", err)
		return
	}
	if a.strategy == StrategyJWT {
		a.loginJWT(w, r, id)
		return
	}
	a.loginSession(w, r, id)
}

func (a *Auth) loginSession(w http.ResponseWriter, r *http.Request, id Identity) {
	ctx := r.Context()
	// A login always starts a new session (no session fixation); the
	// session the client already had, if any, is ended.
	if c, err := r.Cookie(a.cookie.Name); err == nil && c.Value != "" {
		a.dropSession(ctx, hashToken(c.Value))
	}
	raw := newOpaqueToken()
	now := a.now()
	ua, ip := a.clientMetadata(r)
	err := a.sessions.Create(ctx, Session{
		IDHash: hashToken(raw), UserID: id.UserID, CreatedAt: now,
		ExpiresAt: now.Add(a.cookie.TTL), LastSeenAt: now, UserAgent: ua, IP: ip,
	})
	if err != nil {
		a.internalError(w, r, "create session", err)
		return
	}
	http.SetCookie(w, a.sessionCookie(raw, now.Add(a.cookie.TTL), int(a.cookie.TTL/time.Second)))
	writeJSON(w, http.StatusOK, identityResponse{UserID: id.UserID, Email: id.Email})
}

func (a *Auth) loginJWT(w http.ResponseWriter, r *http.Request, id Identity) {
	// Roles are signed into the access token, so they are loaded here and
	// not in Login: cookie sessions load them per request instead.
	roles, err := a.userRoles(r.Context(), id.UserID)
	if err != nil {
		a.internalError(w, r, "load roles", err)
		return
	}
	id.Roles = roles
	raw := newOpaqueToken()
	now := a.now()
	ua, ip := a.clientMetadata(r)
	err = a.tokens.Create(r.Context(), RefreshToken{
		IDHash: hashToken(raw), UserID: id.UserID, CreatedAt: now,
		ExpiresAt: now.Add(a.jwt.refreshTTL), UserAgent: ua, IP: ip,
	})
	if err != nil {
		a.internalError(w, r, "create refresh token", err)
		return
	}
	a.writeAccessToken(w, r, id, now, raw)
}

func (a *Auth) writeAccessToken(w http.ResponseWriter, r *http.Request, id Identity, now time.Time, refresh string) {
	access, err := a.jwt.issue(id, now)
	if err != nil {
		a.internalError(w, r, "issue access token", err)
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: access, TokenType: "Bearer",
		ExpiresIn: int(a.jwt.accessTTL / time.Second), RefreshToken: refresh,
	})
}

// handleLogout ends the current session (cookie) or revokes the refresh
// token in the body (JWT). It succeeds even if there was nothing to end.
func (a *Auth) handleLogout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if a.strategy == StrategyJWT {
		var req refreshRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if req.RefreshToken != "" {
			if err := a.tokens.Revoke(ctx, hashToken(req.RefreshToken), a.now()); err != nil {
				a.internalError(w, r, "revoke refresh token", err)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if c, err := r.Cookie(a.cookie.Name); err == nil && c.Value != "" {
		if err := a.sessions.Delete(ctx, hashToken(c.Value)); err != nil {
			a.internalError(w, r, "delete session", err)
			return
		}
	}
	http.SetCookie(w, a.sessionCookie("", time.Unix(0, 0), -1))
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	id, _ := FromContext(r.Context())
	ctx := r.Context()
	if a.strategy == StrategyJWT {
		if err := a.tokens.RevokeAllForUser(ctx, id.UserID, a.now()); err != nil {
			a.internalError(w, r, "revoke refresh tokens", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := a.sessions.DeleteAllForUser(ctx, id.UserID); err != nil {
		a.internalError(w, r, "delete sessions", err)
		return
	}
	http.SetCookie(w, a.sessionCookie("", time.Unix(0, 0), -1))
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) handleMe(w http.ResponseWriter, r *http.Request) {
	id, _ := FromContext(r.Context())
	roles := id.Roles
	if roles == nil {
		roles = []string{}
	}
	writeJSON(w, http.StatusOK, meResponse{
		UserID: id.UserID, Email: id.Email, Roles: roles, Permissions: a.permissions(roles),
	})
}

// handleRefresh exchanges a refresh token for a new access token. The
// refresh token is not rotated (D7).
func (a *Auth) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if !a.allow(w, r, "refresh:ip:"+a.clientIP(r), a.limits.RefreshPerIP) {
		return
	}
	var req refreshRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.RefreshToken == "" {
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token")
		return
	}
	ctx := r.Context()
	t, err := a.tokens.Get(ctx, hashToken(req.RefreshToken))
	if errors.Is(err, ErrTokenNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token")
		return
	}
	if err != nil {
		a.internalError(w, r, "load refresh token", err)
		return
	}
	now := a.now()
	if t.Revoked() || !now.Before(t.ExpiresAt) {
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token")
		return
	}
	u, err := a.users.GetByID(ctx, t.UserID)
	if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token")
		return
	}
	if err != nil {
		a.internalError(w, r, "load user", err)
		return
	}
	roles, err := a.userRoles(ctx, u.ID)
	if err != nil {
		a.internalError(w, r, "load roles", err)
		return
	}
	a.writeAccessToken(w, r, Identity{UserID: u.ID, Email: u.Email, Roles: roles}, now, "")
}

func (a *Auth) sessionCookie(value string, expires time.Time, maxAge int) *http.Cookie {
	// #nosec G124 -- HttpOnly and SameSite are always set; Secure is on
	// unless CookieConfig.Insecure is set explicitly for local plain HTTP.
	return &http.Cookie{
		Name: a.cookie.Name, Value: value, Path: a.cookie.Path, Domain: a.cookie.Domain,
		Expires: expires, MaxAge: maxAge, Secure: !a.cookie.Insecure, HttpOnly: true,
		SameSite: a.cookie.SameSite,
	}
}

// clientMetadata records who created a session or token, for audit.
func (a *Auth) clientMetadata(r *http.Request) (userAgent, ip string) {
	userAgent = r.UserAgent()
	if len(userAgent) > maxUserAgentSize {
		// Cutting by bytes can split a rune; drop the partial bytes so
		// stores with UTF-8 text columns accept the value.
		userAgent = strings.ToValidUTF8(userAgent[:maxUserAgentSize], "")
	}
	return userAgent, a.clientIP(r)
}

// decodeJSON reads a JSON object of at most maxBodyBytes into dst. On
// failure it writes the error response and returns false.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_request")
		}
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// internalError logs the cause server-side and returns a generic 500, so
// store or crypto details never reach the client.
func (a *Auth) internalError(w http.ResponseWriter, r *http.Request, op string, err error) {
	a.logger.ErrorContext(r.Context(), "goauth: "+op, "err", err)
	writeError(w, http.StatusInternalServerError, "internal_error")
}
