package goauth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"
)

// PasskeyUser is the account a passkey ceremony is for.
type PasskeyUser struct {
	ID     string
	Email  string
	Handle []byte // the WebAuthn user handle: the user ID's bytes, never the email
}

// PasskeyLookup returns the user with a WebAuthn user handle and their
// passkeys. It returns an error wrapping ErrInvalidPasskey for an unknown
// handle or a disabled account.
type PasskeyLookup func(ctx context.Context, userHandle []byte) (PasskeyUser, []Passkey, error)

// PasskeyCeremony verifies WebAuthn registrations and sign-ins (FR-40).
// goauth keeps the ceremony state, the passkeys, the limits and the
// sign-in; a ceremony only builds options and checks responses. The
// go-auth-kit/passkey module implements it.
//
// Verification failures wrap ErrInvalidPasskey, or ErrPasskeyCloned for a
// signature counter that did not increase. Other errors are server
// failures.
type PasskeyCeremony interface {
	// BeginRegistration returns the options for
	// navigator.credentials.create, excluding the user's existing
	// passkeys, and the state FinishRegistration needs.
	BeginRegistration(ctx context.Context, user PasskeyUser, existing []Passkey) (options json.RawMessage, state []byte, err error)
	// FinishRegistration verifies the authenticator's response and returns
	// the new passkey's ID and Data.
	FinishRegistration(ctx context.Context, user PasskeyUser, existing []Passkey, state, response []byte) (Passkey, error)
	// BeginLogin returns the options for navigator.credentials.get, for
	// any discoverable passkey, and the state FinishLogin needs.
	BeginLogin(ctx context.Context) (options json.RawMessage, state []byte, err error)
	// FinishLogin verifies the response, finding its user through lookup,
	// whose errors it returns wrapped. It returns the ID and updated Data
	// (the signature counter) of the passkey used; goauth checks that the
	// ID is one of the passkeys lookup returned.
	FinishLogin(ctx context.Context, state, response []byte, lookup PasskeyLookup) (Passkey, error)
}

// PasskeyConfig enables passkeys. It is off, with no endpoints, while
// Ceremony is nil.
type PasskeyConfig struct {
	Ceremony PasskeyCeremony
}

const (
	passkeySessionTTL   = 5 * time.Minute
	maxPasskeysPerUser  = 5
	maxUserHandleBytes  = 64 // WebAuthn limit on the user handle
	purposePasskeyReg   = "passkey_register"
	purposePasskeyLogin = "passkey_login"
	methodPasskey       = "passkey"
)

func (a *Auth) configurePasskeys(cfg Config) error {
	// The store is kept even with passkeys off, so a password reset still
	// removes passkeys registered while they were on.
	a.passkeyStore = cfg.PasskeyStore
	if cfg.Passkeys.Ceremony == nil {
		return nil
	}
	if cfg.PasskeyStore == nil || cfg.OneTimeTokens == nil {
		return fmt.Errorf("%w: Passkeys needs PasskeyStore and OneTimeTokens", ErrInvalidConfig)
	}
	a.ceremony, a.oneTime = cfg.Passkeys.Ceremony, cfg.OneTimeTokens
	return nil
}

type passkeyBeginResponse struct {
	Session string          `json:"session"`
	Options json.RawMessage `json:"options"`
}

type passkeyFinishRequest struct {
	Session    string          `json:"session"`
	Credential json.RawMessage `json:"credential"`
}

type passkeyInfo struct {
	ID         string     `json:"id"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func encodePasskeyID(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

func (a *Auth) allowPasskey(w http.ResponseWriter, r *http.Request) bool {
	return a.allow(w, r, "passkey", "ip", a.rateLimitIP(r), a.limits.PasskeyPerIP)
}

// registrant is the signed-in user of a registration.
type registrant struct {
	user        PasskeyUser
	existing    []Passkey
	fingerprint []byte // of the password hash: a registration dies with a password change
}

// passwordFingerprint identifies the account's credentials at a moment: a
// password reset changes it.
func passwordFingerprint(u User) []byte {
	sum := sha256.Sum256([]byte("goauth passkey registration\x00" + u.PasswordHash))
	return sum[:]
}

// passkeyAccount loads the signed-in user for a registration, refusing a
// disabled account and credentials issued before the account's last
// change (such as a password reset): a JWT access token outlives a reset.
// It reports whether it answered the request.
func (a *Auth) passkeyAccount(w http.ResponseWriter, r *http.Request, fail func(int, string)) (registrant, bool) {
	id, _ := FromContext(r.Context())
	u, err := a.users.GetByID(r.Context(), id.UserID)
	if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
		fail(http.StatusForbidden, "account_disabled")
		return registrant{}, true
	}
	if err != nil {
		a.internalError(w, r, "load user", err)
		return registrant{}, true
	}
	if id.issuedAt.Before(u.UpdatedAt.Truncate(time.Second)) || id.issuedAt.IsZero() {
		a.audit(r, EventPasskeyRegister, OutcomeFailure, id.UserID, "reason", "stale_credentials")
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return registrant{}, true
	}
	if len(u.ID) > maxUserHandleBytes {
		a.internalError(w, r, "passkey user handle", fmt.Errorf("user ID is %d bytes, over the WebAuthn limit of %d", len(u.ID), maxUserHandleBytes))
		return registrant{}, true
	}
	existing, err := a.passkeyStore.ListForUser(r.Context(), u.ID)
	if err != nil {
		a.internalError(w, r, "list passkeys", err)
		return registrant{}, true
	}
	if len(existing) >= maxPasskeysPerUser {
		fail(http.StatusConflict, "passkey_limit")
		return registrant{}, true
	}
	return registrant{
		user:     PasskeyUser{ID: u.ID, Email: u.Email, Handle: []byte(u.ID)},
		existing: existing, fingerprint: passwordFingerprint(u),
	}, false
}

// beginCeremony stores the ceremony state under a new session token and
// writes the session and options.
func (a *Auth) beginCeremony(w http.ResponseWriter, r *http.Request, purpose, userID string, options json.RawMessage, state []byte) {
	session := newOpaqueToken()
	now := a.now()
	err := a.oneTime.Create(r.Context(), OneTimeToken{
		IDHash: hashToken(session), Purpose: purpose, UserID: userID,
		CreatedAt: now, ExpiresAt: now.Add(passkeySessionTTL), Data: state,
	})
	if err != nil {
		a.internalError(w, r, "store passkey session", err)
		return
	}
	writeJSON(w, http.StatusOK, passkeyBeginResponse{Session: session, Options: options})
}

// consumeSession returns the state of a ceremony session, once. It
// reports false, having answered, for an unknown, used or expired one.
func (a *Auth) consumeSession(w http.ResponseWriter, r *http.Request, session, purpose string, fail func(int, string)) (OneTimeToken, bool) {
	t, err := a.oneTime.Consume(r.Context(), hashToken(session), purpose, a.now())
	if errors.Is(err, ErrTokenNotFound) {
		fail(http.StatusBadRequest, "invalid_session")
		return OneTimeToken{}, false
	}
	if err != nil {
		a.internalError(w, r, "consume passkey session", err)
		return OneTimeToken{}, false
	}
	return t, true
}

func (a *Auth) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !a.allowPasskey(w, r) {
		return
	}
	id, _ := FromContext(r.Context())
	fail := func(status int, reason string) {
		a.audit(r, EventPasskeyRegister, OutcomeFailure, id.UserID, "reason", reason)
		writeError(w, status, reason)
	}
	reg, done := a.passkeyAccount(w, r, fail)
	if done {
		return
	}
	options, state, err := a.ceremony.BeginRegistration(r.Context(), reg.user, reg.existing)
	if err != nil {
		a.internalError(w, r, "begin passkey registration", err)
		return
	}
	// The session also holds the password fingerprint, so a password
	// change voids the registration.
	a.beginCeremony(w, r, purposePasskeyReg, reg.user.ID, options, append(reg.fingerprint, state...))
}

func (a *Auth) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !a.allowPasskey(w, r) {
		return
	}
	var req passkeyFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	id, _ := FromContext(r.Context())
	fail := func(status int, reason string) {
		a.audit(r, EventPasskeyRegister, OutcomeFailure, id.UserID, "reason", reason)
		writeError(w, status, reason)
	}
	// Checked first, and again after the session: the account may have
	// been disabled or reset, or other passkeys added, since the
	// registration began.
	reg, done := a.passkeyAccount(w, r, fail)
	if done {
		return
	}
	t, ok := a.consumeSession(w, r, req.Session, purposePasskeyReg, fail)
	if !ok {
		return
	}
	// A registration is finished only by the user who began it, with the
	// password unchanged since.
	if t.UserID != id.UserID || len(t.Data) < sha256.Size || !hmac.Equal(t.Data[:sha256.Size], reg.fingerprint) {
		fail(http.StatusBadRequest, "invalid_session")
		return
	}
	user, existing := reg.user, reg.existing
	p, err := a.ceremony.FinishRegistration(r.Context(), user, existing, t.Data[sha256.Size:], req.Credential)
	if errors.Is(err, ErrInvalidPasskey) {
		a.logger.InfoContext(r.Context(), "goauth: passkey registration refused", "user_id", user.ID, "err", err)
		fail(http.StatusBadRequest, "invalid_passkey")
		return
	}
	if err != nil {
		a.internalError(w, r, "finish passkey registration", err)
		return
	}
	p.UserID, p.CreatedAt = user.ID, a.now()
	err = a.passkeyStore.Create(r.Context(), p)
	if errors.Is(err, ErrPasskeyExists) {
		fail(http.StatusConflict, "passkey_exists")
		return
	}
	if err != nil {
		a.internalError(w, r, "store passkey", err)
		return
	}
	// A reset running meanwhile may have removed the user's passkeys just
	// before this one was stored: if the password changed, it goes too.
	if !a.registrationStillValid(r, reg) {
		if err := a.passkeyStore.Delete(r.Context(), user.ID, p.ID); err != nil && !errors.Is(err, ErrPasskeyNotFound) {
			a.internalError(w, r, "delete passkey", err)
			return
		}
		fail(http.StatusBadRequest, "invalid_session")
		return
	}
	a.audit(r, EventPasskeyRegister, OutcomeSuccess, user.ID, "passkey_id", encodePasskeyID(p.ID))
	writeJSON(w, http.StatusCreated, map[string]string{"id": encodePasskeyID(p.ID)})
}

// registrationStillValid reports whether the account is still enabled
// with the password the registration began with. A failed read counts as
// changed.
func (a *Auth) registrationStillValid(r *http.Request, reg registrant) bool {
	u, err := a.users.GetByID(r.Context(), reg.user.ID)
	if err != nil {
		a.logger.ErrorContext(r.Context(), "goauth: reload user after passkey registration", "user_id", reg.user.ID, "err", err)
		return false
	}
	return !u.Disabled() && hmac.Equal(passwordFingerprint(u), reg.fingerprint)
}

func (a *Auth) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !a.allowPasskey(w, r) {
		return
	}
	options, state, err := a.ceremony.BeginLogin(r.Context())
	if err != nil {
		a.internalError(w, r, "begin passkey login", err)
		return
	}
	a.beginCeremony(w, r, purposePasskeyLogin, "", options, state)
}

func (a *Auth) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !a.allowPasskey(w, r) {
		return
	}
	var req passkeyFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// account is the user the handle named, once found, even when the
	// sign-in is refused: events name an existing account.
	var account string
	fail := func(status int, reason string) {
		a.audit(r, EventLoginFailure, OutcomeFailure, account, "method", methodPasskey, "reason", reason)
		writeError(w, status, reason)
	}
	t, ok := a.consumeSession(w, r, req.Session, purposePasskeyLogin, fail)
	if !ok {
		return
	}
	ctx := r.Context()
	// The lookup's result is kept, to check the passkey the ceremony
	// returns against what the store holds for that user.
	var user PasskeyUser
	var known []Passkey
	lookup := func(ctx context.Context, handle []byte) (PasskeyUser, []Passkey, error) {
		// The handle comes from the client before any signature check: one
		// that no registration could have produced is unknown, not a
		// store error.
		if len(handle) == 0 || len(handle) > maxUserHandleBytes || !utf8.Valid(handle) || bytes.IndexByte(handle, 0) >= 0 {
			return PasskeyUser{}, nil, fmt.Errorf("%w: malformed user handle", ErrInvalidPasskey)
		}
		u, err := a.users.GetByID(ctx, string(handle))
		if err == nil {
			account = u.ID
		}
		if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
			return PasskeyUser{}, nil, fmt.Errorf("%w: unknown or disabled user", ErrInvalidPasskey)
		}
		if err != nil {
			return PasskeyUser{}, nil, fmt.Errorf("goauth: load user: %w", err)
		}
		if known, err = a.passkeyStore.ListForUser(ctx, u.ID); err != nil {
			return PasskeyUser{}, nil, fmt.Errorf("goauth: list passkeys: %w", err)
		}
		user = PasskeyUser{ID: u.ID, Email: u.Email, Handle: []byte(u.ID)}
		return user, known, nil
	}
	used, err := a.ceremony.FinishLogin(ctx, t.Data, req.Credential, lookup)
	switch {
	case errors.Is(err, ErrPasskeyCloned):
		a.logger.WarnContext(ctx, "goauth: possible cloned passkey, sign-in refused", "user_id", user.ID, "err", err)
		fail(http.StatusUnauthorized, "invalid_credentials")
		return
	case errors.Is(err, ErrInvalidPasskey):
		fail(http.StatusUnauthorized, "invalid_credentials")
		return
	case err != nil:
		a.internalError(w, r, "finish passkey login", err)
		return
	}
	// Only a passkey the store holds for the looked-up user signs in; the
	// ceremony contributes the new Data alone.
	stored, ok := findPasskey(known, used.ID)
	if !ok {
		a.internalError(w, r, "finish passkey login", errors.New("ceremony returned a passkey the lookup did not"))
		return
	}
	prev := stored.Data
	stored.Data, stored.LastUsedAt = used.Data, a.now()
	err = a.passkeyStore.Update(ctx, stored, prev)
	if errors.Is(err, ErrPasskeyNotFound) { // deleted, or used by another sign-in, meanwhile
		fail(http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err != nil {
		a.internalError(w, r, "update passkey", err)
		return
	}
	a.signIn(w, r, Identity{UserID: user.ID, Email: user.Email}, methodPasskey, "passkey_id", encodePasskeyID(stored.ID))
}

func findPasskey(ps []Passkey, id []byte) (Passkey, bool) {
	for _, p := range ps {
		if string(p.ID) == string(id) {
			return p, true
		}
	}
	return Passkey{}, false
}

func (a *Auth) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	if !a.allowPasskey(w, r) {
		return
	}
	id, _ := FromContext(r.Context())
	ps, err := a.passkeyStore.ListForUser(r.Context(), id.UserID)
	if err != nil {
		a.internalError(w, r, "list passkeys", err)
		return
	}
	out := make([]passkeyInfo, len(ps))
	for i, p := range ps {
		out[i] = passkeyInfo{ID: encodePasskeyID(p.ID), CreatedAt: p.CreatedAt.UTC()}
		if !p.LastUsedAt.IsZero() {
			used := p.LastUsedAt.UTC()
			out[i].LastUsedAt = &used
		}
	}
	writeJSON(w, http.StatusOK, map[string][]passkeyInfo{"passkeys": out})
}

func (a *Auth) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	if !a.allowPasskey(w, r) {
		return
	}
	id, _ := FromContext(r.Context())
	raw, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err == nil {
		err = a.passkeyStore.Delete(r.Context(), id.UserID, raw)
	}
	var corrupt base64.CorruptInputError
	if errors.As(err, &corrupt) || errors.Is(err, ErrPasskeyNotFound) {
		a.audit(r, EventPasskeyDelete, OutcomeFailure, id.UserID, "reason", "not_found")
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		a.internalError(w, r, "delete passkey", err)
		return
	}
	a.audit(r, EventPasskeyDelete, OutcomeSuccess, id.UserID, "passkey_id", encodePasskeyID(raw))
	w.WriteHeader(http.StatusNoContent)
}
