package goauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// OAuthProfile is what a provider asserts about the signed-in account.
type OAuthProfile struct {
	Subject       string // the provider's stable user ID; required
	Email         string
	EmailVerified bool // whether the provider asserts the email is verified
}

// OAuthProvider is an OAuth 2.0 provider used for sign-in. goauth runs the
// authorization code flow with state and PKCE (S256); a provider only
// builds its authorization URL and turns a code into a profile.
type OAuthProvider interface {
	// Name identifies the provider in URLs and stored identities, for
	// example "github". It must match [a-z0-9-]+ and never change.
	Name() string
	// AuthCodeURL returns the provider URL the browser is sent to. It must
	// carry state, the S256 codeChallenge and redirectURI.
	AuthCodeURL(state, codeChallenge, redirectURI string) string
	// Exchange trades an authorization code, with the PKCE codeVerifier,
	// for the account's profile.
	Exchange(ctx context.Context, code, codeVerifier, redirectURI string) (OAuthProfile, error)
}

// OAuthConfig enables OAuth sign-in. It is off, with no endpoints, while
// Providers is empty.
type OAuthConfig struct {
	// CallbackURL is the public URL where goauth's handler is mounted, for
	// example "https://api.example.com/auth". Each provider's callback is
	// CallbackURL + "/oauth/<name>/callback" and must be registered with
	// the provider. It must be https, or http only for localhost.
	CallbackURL string
	// RedirectURL is the application page the browser lands on after the
	// flow, with "?error=<code>" on failure. Under StrategyJWT a sign-in
	// lands with "#code=<code>&provider=<name>", to be POSTed to
	// /oauth/<name>/exchange. A link lands with
	// "#link_code=<code>&provider=<name>", to be POSTed, signed in as the
	// user who started it, to /oauth/<name>/link/complete. It must be
	// https, or http only for localhost.
	RedirectURL string
	Providers   []OAuthProvider
}

const (
	oauthStateTTL    = 10 * time.Minute
	oauthLinkTTL     = 5 * time.Minute
	oauthExchangeTTL = time.Minute
	oauthCookieName  = "goauth_oauth"
)

var providerName = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// oauthSetup is a resolved OAuthConfig.
type oauthSetup struct {
	callbackBase string // CallbackURL without a trailing slash
	cookiePath   string
	secure       bool
	redirect     *url.URL
	providers    map[string]OAuthProvider
}

func (a *Auth) configureOAuth(cfg Config) error {
	c := cfg.OAuth
	if len(c.Providers) == 0 {
		if c.CallbackURL != "" || c.RedirectURL != "" {
			return fmt.Errorf("%w: OAuth URLs are set but OAuth.Providers is empty", ErrInvalidConfig)
		}
		return nil
	}
	callback, err := parseHTTPSURL("OAuth.CallbackURL", c.CallbackURL)
	if err != nil {
		return err
	}
	if callback.RawQuery != "" || callback.Fragment != "" {
		return fmt.Errorf("%w: OAuth.CallbackURL must not have a query or fragment", ErrInvalidConfig)
	}
	redirect, err := parseHTTPSURL("OAuth.RedirectURL", c.RedirectURL)
	if err != nil {
		return err
	}
	if redirect.Fragment != "" {
		return fmt.Errorf("%w: OAuth.RedirectURL must not have a fragment", ErrInvalidConfig)
	}
	if cfg.OAuthIdentities == nil || cfg.OneTimeTokens == nil {
		return fmt.Errorf("%w: OAuth needs OAuthIdentities and OneTimeTokens", ErrInvalidConfig)
	}
	providers := make(map[string]OAuthProvider, len(c.Providers))
	for _, p := range c.Providers {
		if p == nil {
			return fmt.Errorf("%w: OAuth.Providers has a nil provider", ErrInvalidConfig)
		}
		name := p.Name()
		if !providerName.MatchString(name) {
			return fmt.Errorf("%w: OAuth provider name %q must match [a-z0-9-]+", ErrInvalidConfig, name)
		}
		if _, dup := providers[name]; dup {
			return fmt.Errorf("%w: OAuth provider %q is listed twice", ErrInvalidConfig, name)
		}
		providers[name] = p
	}
	base := strings.TrimSuffix(callback.String(), "/")
	a.oauth = &oauthSetup{
		callbackBase: base,
		cookiePath:   strings.TrimSuffix(callback.Path, "/") + "/oauth/",
		secure:       callback.Scheme == "https",
		redirect:     redirect,
		providers:    providers,
	}
	a.identities, a.oneTime = cfg.OAuthIdentities, cfg.OneTimeTokens
	return nil
}

func (s *oauthSetup) callbackURL(provider string) string {
	return s.callbackBase + "/oauth/" + provider + "/callback"
}

func codeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// OAuth one-time token purposes are per provider, so a token issued for
// one provider never works for another.
func oauthPurpose(kind, provider string) string { return kind + ":" + provider }

// oauthAttempt is the provider and flow a request belongs to, for its
// events and redirects.
type oauthAttempt struct {
	provider OAuthProvider
	name     string
	linkUser string // set when linking to a signed-in user
}

// provider resolves {provider}, answering 404 when it is not configured.
func (a *Auth) provider(w http.ResponseWriter, r *http.Request) (oauthAttempt, bool) {
	name := r.PathValue("provider")
	p, ok := a.oauth.providers[name]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return oauthAttempt{}, false
	}
	return oauthAttempt{provider: p, name: name}, true
}

func (a *Auth) oauthCookie(value string, maxAge int) *http.Cookie {
	// #nosec G124 -- HttpOnly and SameSite are always set; Secure is on
	// unless CallbackURL is http on localhost.
	return &http.Cookie{
		Name: oauthCookieName, Value: value, Path: a.oauth.cookiePath, MaxAge: maxAge,
		HttpOnly: true, Secure: a.oauth.secure, SameSite: http.SameSiteLaxMode,
	}
}

// land redirects the browser to RedirectURL with query parameters added
// and an optional fragment.
func (a *Auth) land(w http.ResponseWriter, r *http.Request, query url.Values, fragment url.Values) {
	u := *a.oauth.redirect
	q := u.Query()
	for k, v := range query {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	if fragment != nil {
		u.Fragment = fragment.Encode()
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// fail records the failure and lands on RedirectURL with ?error=reason.
func (a *Auth) fail(w http.ResponseWriter, r *http.Request, at oauthAttempt, reason string) {
	if at.linkUser != "" {
		a.audit(r, EventOAuthLink, OutcomeFailure, at.linkUser, "provider", at.name, "reason", reason)
	} else {
		a.audit(r, EventLoginFailure, OutcomeFailure, "", "method", methodOAuth, "provider", at.name, "reason", reason)
	}
	a.land(w, r, url.Values{"error": {reason}}, nil)
}

func (a *Auth) serverError(w http.ResponseWriter, r *http.Request, at oauthAttempt, op string, err error) {
	a.logger.ErrorContext(r.Context(), "goauth: oauth "+op, "provider", at.name, "err", err)
	a.fail(w, r, at, "server_error")
}

// handleOAuthStart redirects to the provider. With ?link=<ticket> it
// starts linking the provider to the ticket's user.
func (a *Auth) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	at, ok := a.provider(w, r)
	if !ok || !a.allowNavigation(w, r) {
		return
	}
	ctx := r.Context()
	if r.URL.Query().Has("link") {
		t, err := a.oneTime.Consume(ctx, hashToken(r.URL.Query().Get("link")), oauthPurpose("oauth_link", at.name), a.now())
		if errors.Is(err, ErrTokenNotFound) {
			a.fail(w, r, at, "invalid_state")
			return
		}
		if err != nil {
			a.serverError(w, r, at, "consume link ticket", err)
			return
		}
		at.linkUser = t.UserID
	}
	state, verifier := newOpaqueToken(), newOpaqueToken()
	now := a.now()
	err := a.oneTime.Create(ctx, OneTimeToken{
		IDHash: hashToken(state), Purpose: oauthPurpose("oauth_state", at.name), UserID: at.linkUser,
		CreatedAt: now, ExpiresAt: now.Add(oauthStateTTL),
	})
	if err != nil {
		a.serverError(w, r, at, "store state", err)
		return
	}
	http.SetCookie(w, a.oauthCookie(verifier, int(oauthStateTTL/time.Second)))
	authURL := at.provider.AuthCodeURL(state, codeChallenge(verifier), a.oauth.callbackURL(at.name))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (a *Auth) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	at, ok := a.provider(w, r)
	if !ok {
		return
	}
	http.SetCookie(w, a.oauthCookie("", -1))
	if !a.allowNavigation(w, r) {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()

	state := q.Get("state")
	if state == "" {
		a.fail(w, r, at, "invalid_state")
		return
	}
	st, err := a.oneTime.Consume(ctx, hashToken(state), oauthPurpose("oauth_state", at.name), a.now())
	if errors.Is(err, ErrTokenNotFound) {
		a.fail(w, r, at, "invalid_state")
		return
	}
	if err != nil {
		a.serverError(w, r, at, "consume state", err)
		return
	}
	at.linkUser = st.UserID
	if q.Has("error") {
		a.fail(w, r, at, "access_denied")
		return
	}
	verifier, err := r.Cookie(oauthCookieName)
	if err != nil || verifier.Value == "" {
		a.fail(w, r, at, "invalid_state")
		return
	}
	profile, err := at.provider.Exchange(ctx, q.Get("code"), verifier.Value, a.oauth.callbackURL(at.name))
	if err != nil {
		a.logger.WarnContext(ctx, "goauth: oauth exchange failed", "provider", at.name, "err", err)
		a.fail(w, r, at, "provider_error")
		return
	}
	if profile.Subject == "" {
		a.logger.WarnContext(ctx, "goauth: oauth profile without subject", "provider", at.name)
		a.fail(w, r, at, "provider_error")
		return
	}
	if at.linkUser != "" {
		a.pendLink(w, r, at, profile)
		return
	}
	a.completeSignIn(w, r, at, profile)
}

// allowNavigation applies OAuthPerIP to a browser navigation, which lands
// on RedirectURL with ?error=rate_limited rather than a JSON 429.
func (a *Auth) allowNavigation(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := a.checkLimit(r, "oauth", "ip", a.rateLimitIP(r), a.limits.OAuthPerIP); ok {
		return true
	}
	a.land(w, r, url.Values{"error": {"rate_limited"}}, nil)
	return false
}

// pendLink ends a link flow at the callback. The browser that reached the
// callback may not belong to the user who started the link (a link URL
// can be sent to anyone), so the link is not stored here. The browser
// lands with a short-lived link code, which only that user can complete
// at /oauth/{provider}/link/complete.
//
// The code is "<base64url(subject)>.<random>" and its purpose includes the
// subject, so the subject travels with the code yet cannot be changed.
func (a *Auth) pendLink(w http.ResponseWriter, r *http.Request, at oauthAttempt, profile OAuthProfile) {
	code := base64.RawURLEncoding.EncodeToString([]byte(profile.Subject)) + "." + newOpaqueToken()
	now := a.now()
	err := a.oneTime.Create(r.Context(), OneTimeToken{
		IDHash: hashToken(code), Purpose: linkPurpose(at.name, profile.Subject), UserID: at.linkUser,
		CreatedAt: now, ExpiresAt: now.Add(oauthExchangeTTL),
	})
	if err != nil {
		a.serverError(w, r, at, "store link code", err)
		return
	}
	a.land(w, r, nil, url.Values{"link_code": {code}, "provider": {at.name}})
}

func linkPurpose(provider, subject string) string {
	return oauthPurpose("oauth_link_code", provider) + ":" + subject
}

// handleOAuthLinkComplete stores a pending link, only for the signed-in
// user who started it.
func (a *Auth) handleOAuthLinkComplete(w http.ResponseWriter, r *http.Request) {
	at, ok := a.provider(w, r)
	if !ok || !a.allow(w, r, "oauth", "ip", a.rateLimitIP(r), a.limits.OAuthPerIP) {
		return
	}
	var req codeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	id, _ := FromContext(r.Context())
	refuse := func(status int, reason string) {
		a.audit(r, EventOAuthLink, OutcomeFailure, id.UserID, "provider", at.name, "reason", reason)
		writeError(w, status, reason)
	}
	ctx := r.Context()
	encoded, _, found := strings.Cut(req.Code, ".")
	subject, err := base64.RawURLEncoding.DecodeString(encoded)
	if !found || err != nil || len(subject) == 0 {
		refuse(http.StatusBadRequest, "invalid_code")
		return
	}
	t, err := a.oneTime.Consume(ctx, hashToken(req.Code), linkPurpose(at.name, string(subject)), a.now())
	if errors.Is(err, ErrTokenNotFound) {
		refuse(http.StatusBadRequest, "invalid_code")
		return
	}
	if err != nil {
		a.internalError(w, r, "consume link code", err)
		return
	}
	if t.UserID != id.UserID {
		refuse(http.StatusForbidden, "link_mismatch")
		return
	}
	err = a.identities.Create(ctx, OAuthIdentity{Provider: at.name, Subject: string(subject), UserID: id.UserID, CreatedAt: a.now()})
	if errors.Is(err, ErrIdentityTaken) {
		existing, gerr := a.identities.Get(ctx, at.name, string(subject))
		if gerr != nil {
			a.internalError(w, r, "load identity", gerr)
			return
		}
		if existing.UserID != id.UserID {
			refuse(http.StatusConflict, "identity_taken")
			return
		}
		err = nil // already linked to this user
	}
	if err != nil {
		a.internalError(w, r, "store identity", err)
		return
	}
	a.audit(r, EventOAuthLink, OutcomeSuccess, id.UserID, "provider", at.name)
	w.WriteHeader(http.StatusNoContent)
}

// completeSignIn signs in the user of a known identity, or signs up a new
// one (G4). Accounts are never linked by email.
func (a *Auth) completeSignIn(w http.ResponseWriter, r *http.Request, at oauthAttempt, profile OAuthProfile) {
	ctx := r.Context()
	var u User
	ident, err := a.identities.Get(ctx, at.name, profile.Subject)
	switch {
	case err == nil:
		u, err = a.users.GetByID(ctx, ident.UserID)
		if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
			a.fail(w, r, at, "account_disabled")
			return
		}
		if err != nil {
			a.serverError(w, r, at, "load user", err)
			return
		}
	case errors.Is(err, ErrIdentityNotFound):
		var reason string
		if u, reason, err = a.signUp(ctx, at, profile); err != nil {
			a.serverError(w, r, at, "sign up", err)
			return
		}
		if reason != "" {
			a.fail(w, r, at, reason)
			return
		}
		a.audit(r, EventRegister, OutcomeSuccess, u.ID, "method", methodOAuth, "provider", at.name)
	default:
		a.serverError(w, r, at, "load identity", err)
		return
	}

	id := Identity{UserID: u.ID, Email: u.Email}
	if a.strategy == StrategyCookie {
		if err := a.startSession(w, r, id, methodOAuth, "provider", at.name); err != nil {
			a.serverError(w, r, at, "create session", err)
			return
		}
		a.land(w, r, nil, nil)
		return
	}
	code := newOpaqueToken()
	now := a.now()
	err = a.oneTime.Create(ctx, OneTimeToken{
		IDHash: hashToken(code), Purpose: oauthPurpose("oauth_exchange", at.name), UserID: u.ID,
		CreatedAt: now, ExpiresAt: now.Add(oauthExchangeTTL),
	})
	if err != nil {
		a.serverError(w, r, at, "store exchange code", err)
		return
	}
	a.land(w, r, nil, url.Values{"code": {code}, "provider": {at.name}})
}

// signUp creates an account without a password, and its identity, for a
// new provider account with a verified email that no account uses. A
// non-empty reason is a refusal.
func (a *Auth) signUp(ctx context.Context, at oauthAttempt, profile OAuthProfile) (User, string, error) {
	if !profile.EmailVerified {
		return User{}, "email_unverified", nil
	}
	email, err := normalizeEmail(profile.Email)
	if err != nil {
		a.logger.WarnContext(ctx, "goauth: oauth provider gave an unusable email", "provider", at.name, "err", err)
		return User{}, "email_unverified", nil
	}
	now := a.now()
	// An existing account with this email refuses the sign-up: accounts
	// are never linked by email (G4).
	u := User{ID: rand.Text(), Email: email, CreatedAt: now, UpdatedAt: now}
	if err := a.users.Create(ctx, u); errors.Is(err, ErrEmailTaken) {
		return User{}, "account_exists", nil
	} else if err != nil {
		return User{}, "", fmt.Errorf("create user: %w", err)
	}
	// No transaction spans both stores: if this fails, the account exists
	// without its identity, and a retry is refused as account_exists.
	if err := a.identities.Create(ctx, OAuthIdentity{Provider: at.name, Subject: profile.Subject, UserID: u.ID, CreatedAt: now}); err != nil {
		return User{}, "", fmt.Errorf("create identity for user %s: %w", u.ID, err)
	}
	return u, "", nil
}

type linkResponse struct {
	URL string `json:"url"`
}

// handleOAuthLink issues a link ticket for the signed-in user. The app
// sends the browser to the returned URL, so the flow starts with a
// first-party navigation to goauth.
func (a *Auth) handleOAuthLink(w http.ResponseWriter, r *http.Request) {
	at, ok := a.provider(w, r)
	if !ok || !a.allow(w, r, "oauth", "ip", a.rateLimitIP(r), a.limits.OAuthPerIP) {
		return
	}
	id, _ := FromContext(r.Context())
	ticket := newOpaqueToken()
	now := a.now()
	err := a.oneTime.Create(r.Context(), OneTimeToken{
		IDHash: hashToken(ticket), Purpose: oauthPurpose("oauth_link", at.name), UserID: id.UserID,
		CreatedAt: now, ExpiresAt: now.Add(oauthLinkTTL),
	})
	if err != nil {
		a.internalError(w, r, "store link ticket", err)
		return
	}
	link := a.oauth.callbackBase + "/oauth/" + at.name + "/login?" + url.Values{"link": {ticket}}.Encode()
	writeJSON(w, http.StatusOK, linkResponse{URL: link})
}

type codeRequest struct {
	Code string `json:"code"`
}

// handleOAuthExchange trades an exchange code from the redirect fragment
// for a JWT pair (StrategyJWT only).
func (a *Auth) handleOAuthExchange(w http.ResponseWriter, r *http.Request) {
	at, ok := a.provider(w, r)
	if !ok || !a.allow(w, r, "oauth", "ip", a.rateLimitIP(r), a.limits.OAuthPerIP) {
		return
	}
	var req codeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	invalid := func() {
		a.audit(r, EventLoginFailure, OutcomeFailure, "", "method", methodOAuth, "provider", at.name, "reason", "invalid_code")
		writeError(w, http.StatusBadRequest, "invalid_code")
	}
	ctx := r.Context()
	t, err := a.oneTime.Consume(ctx, hashToken(req.Code), oauthPurpose("oauth_exchange", at.name), a.now())
	if errors.Is(err, ErrTokenNotFound) {
		invalid()
		return
	}
	if err != nil {
		a.internalError(w, r, "consume exchange code", err)
		return
	}
	u, err := a.users.GetByID(ctx, t.UserID)
	if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
		invalid()
		return
	}
	if err != nil {
		a.internalError(w, r, "load user", err)
		return
	}
	a.loginJWT(w, r, Identity{UserID: u.ID, Email: u.Email}, methodOAuth, "provider", at.name)
}
