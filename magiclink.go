package goauth

import (
	"context"
	"errors"
	"net/http"
)

// RequestMagicLink emails a sign-in link to email if it belongs to an
// existing, enabled account. For any other address it does nothing and
// returns nil, so callers cannot tell. It returns ErrInvalidEmail for a
// malformed address and ErrNotEnabled when Config.MagicLink is off.
// Unlike POST /magic-link it runs synchronously.
func (a *Auth) RequestMagicLink(ctx context.Context, email string) error {
	if a.magic == nil {
		return ErrNotEnabled
	}
	_, err := a.sendLink(ctx, email, PurposeMagicLink, EmailMagicLink, a.magic)
	return err
}

// VerifyMagicLink uses up a token from a magic-link email and returns the
// identity it signs in, without issuing a session or tokens; POST
// /magic-link/verify does that. It returns ErrInvalidToken for an
// unknown, used or expired token or a disabled account.
func (a *Auth) VerifyMagicLink(ctx context.Context, token string) (Identity, error) {
	if a.magic == nil {
		return Identity{}, ErrNotEnabled
	}
	u, err := a.consumeLink(ctx, token, PurposeMagicLink)
	if err != nil {
		return Identity{}, err
	}
	return Identity{UserID: u.ID, Email: u.Email}, nil
}

type tokenRequest struct {
	Token string `json:"token"`
}

func (a *Auth) handleMagicLink(w http.ResponseWriter, r *http.Request) {
	a.handleEmailLink(w, r, PurposeMagicLink, EmailMagicLink, EventMagicLinkRequest, a.magic)
}

// handleMagicLinkVerify signs in like /login: a session cookie or a JWT
// pair, per the configured strategy.
func (a *Auth) handleMagicLinkVerify(w http.ResponseWriter, r *http.Request) {
	if !a.allow(w, r, "token_use", "ip", a.rateLimitIP(r), a.limits.TokenUsePerIP) {
		return
	}
	var req tokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	id, err := a.VerifyMagicLink(r.Context(), req.Token)
	if errors.Is(err, ErrInvalidToken) {
		a.audit(r, EventLoginFailure, OutcomeFailure, "", "reason", "invalid_token", "method", methodMagicLink)
		writeError(w, http.StatusBadRequest, "invalid_token")
		return
	}
	if err != nil {
		a.internalError(w, r, "verify magic link", err)
		return
	}
	a.signIn(w, r, id, methodMagicLink)
}
