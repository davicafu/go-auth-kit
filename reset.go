package goauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// RequestPasswordReset emails a reset link to email if it belongs to an
// existing, enabled account. For any other address it does nothing and
// returns nil, so callers cannot tell. It returns ErrInvalidEmail for a
// malformed address and ErrNotEnabled when Config.PasswordReset is off.
// Unlike POST /password/forgot it runs synchronously.
func (a *Auth) RequestPasswordReset(ctx context.Context, email string) error {
	if a.reset == nil {
		return ErrNotEnabled
	}
	_, err := a.sendLink(ctx, email, PurposePasswordReset, EmailPasswordReset, a.reset)
	return err
}

// ResetPassword sets a new password with a token from a reset email. The
// password policy is checked first, so a rejected password leaves the
// token usable. On success every other reset token of the user is
// deleted and every session and refresh token is ended (FR-28). It
// returns ErrInvalidToken for an unknown, used or expired token or a
// disabled account. Any pending magic link of the user is deleted too.
func (a *Auth) ResetPassword(ctx context.Context, token, password string) error {
	_, err := a.resetPassword(ctx, token, password)
	return err
}

// sendLink creates a one-time token for the account of email and mails
// its link. It returns the account's ID, or "" when no email was sent
// because the account does not exist or is disabled.
func (a *Auth) sendLink(ctx context.Context, email, purpose, kind string, l *emailLink) (string, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return "", err
	}
	u, err := a.users.GetByEmail(ctx, email)
	if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("goauth: load user: %w", err)
	}
	raw := newOpaqueToken()
	now := a.now()
	t := OneTimeToken{IDHash: hashToken(raw), Purpose: purpose, UserID: u.ID, CreatedAt: now, ExpiresAt: now.Add(l.ttl)}
	if err := a.oneTime.Create(ctx, t); err != nil {
		return u.ID, fmt.Errorf("goauth: create %s token: %w", purpose, err)
	}
	if err := a.mailer.Send(ctx, Email{To: u.Email, Kind: kind, URL: l.link(raw), ExpiresAt: t.ExpiresAt}); err != nil {
		return u.ID, fmt.Errorf("goauth: send %s email: %w", kind, err)
	}
	return u.ID, nil
}

// consumeLink uses up a one-time token and returns its enabled account.
func (a *Auth) consumeLink(ctx context.Context, token, purpose string) (User, error) {
	if token == "" {
		return User{}, ErrInvalidToken
	}
	t, err := a.oneTime.Consume(ctx, hashToken(token), purpose, a.now())
	if errors.Is(err, ErrTokenNotFound) {
		return User{}, ErrInvalidToken
	}
	if err != nil {
		return User{}, fmt.Errorf("goauth: consume %s token: %w", purpose, err)
	}
	u, err := a.users.GetByID(ctx, t.UserID)
	if errors.Is(err, ErrUserNotFound) || (err == nil && u.Disabled()) {
		return User{}, ErrInvalidToken
	}
	if err != nil {
		return User{}, fmt.Errorf("goauth: load user: %w", err)
	}
	return u, nil
}

func (a *Auth) resetPassword(ctx context.Context, token, password string) (string, error) {
	if a.reset == nil {
		return "", ErrNotEnabled
	}
	password = normalizePassword(password)
	if err := a.validatePassword(ctx, password); err != nil {
		return "", err
	}
	// Hashing before the token is used means a password the hasher
	// rejects (too long) leaves the link usable, like any weak password.
	hash, err := a.hasher.Hash(ctx, password)
	if err != nil {
		return "", fmt.Errorf("goauth: hash password: %w", err)
	}
	u, err := a.consumeLink(ctx, token, PurposePasswordReset)
	if err != nil {
		return "", err
	}
	// Sessions end before the password changes: if ending them fails, the
	// account keeps its old password rather than a new password with the
	// old sessions still alive. They end again afterwards, for any session
	// opened with the old password in between.
	if err := a.endAllForUser(ctx, u.ID); err != nil {
		return u.ID, err
	}
	if err := a.replacePasswordHash(ctx, u, hash); err != nil {
		return u.ID, fmt.Errorf("goauth: store password: %w", err)
	}
	// Every pending link ends too: a magic link would still sign in, and a
	// passkey registration begun before the reset would still add a
	// passkey.
	for _, purpose := range []string{PurposePasswordReset, PurposeMagicLink, purposePasskeyReg} {
		if err := a.oneTime.DeleteAllForUser(ctx, u.ID, purpose); err != nil {
			return u.ID, fmt.Errorf("goauth: delete %s tokens: %w", purpose, err)
		}
	}
	// Provider accounts linked by whoever controlled the account before
	// the reset (for example someone who registered this email first) lose
	// access too; the owner can link their own again.
	if a.identities != nil {
		if err := a.identities.DeleteAllForUser(ctx, u.ID); err != nil {
			return u.ID, fmt.Errorf("goauth: delete oauth identities: %w", err)
		}
	}
	// Passkeys too, for the same reason.
	if a.passkeyStore != nil {
		if err := a.passkeyStore.DeleteAllForUser(ctx, u.ID); err != nil {
			return u.ID, fmt.Errorf("goauth: delete passkeys: %w", err)
		}
	}
	if err := a.endAllForUser(ctx, u.ID); err != nil {
		return u.ID, err
	}
	return u.ID, nil
}

// replacePasswordHash stores hash whatever the current one is. The store
// only offers compare-and-swap, so a concurrent change (a rehash during a
// login) is retried with the reloaded hash.
func (a *Auth) replacePasswordHash(ctx context.Context, u User, hash string) error {
	for range 3 {
		err := a.users.UpdatePasswordHash(ctx, u.ID, u.PasswordHash, hash, a.now())
		if !errors.Is(err, ErrPasswordHashChanged) {
			return err
		}
		if u, err = a.users.GetByID(ctx, u.ID); err != nil {
			return err
		}
	}
	return ErrPasswordHashChanged
}

// endAllForUser ends every session or refresh token of the user.
func (a *Auth) endAllForUser(ctx context.Context, userID string) error {
	if a.strategy == StrategyJWT {
		if err := a.tokens.RevokeAllForUser(ctx, userID, a.now()); err != nil {
			return fmt.Errorf("goauth: revoke refresh tokens: %w", err)
		}
		return nil
	}
	if err := a.sessions.DeleteAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("goauth: delete sessions: %w", err)
	}
	return nil
}

type emailRequest struct {
	Email string `json:"email"`
}

type resetRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// handleEmailLink answers 202 at once and sends the link in the
// background, so neither the answer nor its timing reveals whether the
// account exists (F5).
func (a *Auth) handleEmailLink(w http.ResponseWriter, r *http.Request, purpose, kind, event string, l *emailLink) {
	if !a.allow(w, r, "email_link", "ip", a.rateLimitIP(r), a.limits.EmailLinkPerIP) {
		return
	}
	var req emailRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	email, err := normalizeEmail(req.Email)
	if err == nil {
		if !a.allow(w, r, "email_link", "email", hashToken(email), a.limits.EmailLinkPerEmail) {
			return
		}
		audit := a.auditer(r)
		a.inBackground(r, purpose, func(ctx context.Context) {
			userID, err := a.sendLink(ctx, email, purpose, kind, l)
			if err != nil {
				a.logger.ErrorContext(ctx, "goauth: email link", "flow", purpose, "user_id", userID, "err", err)
				return
			}
			audit(ctx, event, OutcomeSuccess, userID)
		})
	}
	w.WriteHeader(http.StatusAccepted)
}

func (a *Auth) handleForgot(w http.ResponseWriter, r *http.Request) {
	a.handleEmailLink(w, r, PurposePasswordReset, EmailPasswordReset, EventResetRequested, a.reset)
}

func (a *Auth) handleReset(w http.ResponseWriter, r *http.Request) {
	if !a.allow(w, r, "token_use", "ip", a.rateLimitIP(r), a.limits.TokenUsePerIP) {
		return
	}
	var req resetRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	userID, err := a.resetPassword(r.Context(), req.Token, req.Password)
	switch {
	case err == nil:
		a.audit(r, EventResetCompleted, OutcomeSuccess, userID)
		a.audit(r, EventTokenRevoke, OutcomeSuccess, userID, "reason", "password_reset")
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrInvalidToken):
		a.audit(r, EventResetCompleted, OutcomeFailure, "", "reason", "invalid_token")
		writeError(w, http.StatusBadRequest, "invalid_token")
	case passwordErrorCode(err) != "":
		writeError(w, http.StatusBadRequest, passwordErrorCode(err))
	default:
		a.internalError(w, r, "reset password", err)
	}
}
