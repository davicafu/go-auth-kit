package goauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

func (e *env) requestMagicLink(t *testing.T, m *recordingMailer, email string, opts ...reqOpt) []goauth.Email {
	t.Helper()
	w := e.do(t, "POST", "/auth/magic-link", map[string]string{"email": email}, opts...)
	wantStatus(t, w, http.StatusAccepted)
	if w.Body.Len() != 0 {
		t.Fatalf("magic-link body = %q, want empty", w.Body.String())
	}
	e.flush(t)
	return m.take()
}

func (e *env) verifyMagicLink(t *testing.T, token string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, "POST", "/auth/magic-link/verify", map[string]string{"token": token}, opts...)
}

// FR-38: only an existing, enabled account gets a link, valid 15 minutes.
func TestMagicLink_Request(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	mails := e.requestMagicLink(t, m, "Ada@Example.com ")
	if len(mails) != 1 {
		t.Fatalf("emails = %+v", mails)
	}
	got := mails[0]
	if got.To != "ada@example.com" || got.Kind != goauth.EmailMagicLink ||
		!strings.HasPrefix(got.URL, "https://app.example.com/magic?token=") ||
		!got.ExpiresAt.Equal(e.clock.Now().Add(15*time.Minute)) {
		t.Fatalf("email = %+v", got)
	}
	for _, email := range []string{"nobody@example.com", "not-an-email"} {
		if mails := e.requestMagicLink(t, m, email); len(mails) != 0 {
			t.Fatalf("%s: emails = %+v", email, mails)
		}
	}
}

// FR-39: the link signs in once, with the configured strategy.
func TestMagicLink_Verify(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e, m := resetEnv(t, strategy)
			e.userWithRoles(t, "ada@example.com", "viewer")
			tok := linkToken(t, e.requestMagicLink(t, m, "ada@example.com")[0])

			w := e.verifyMagicLink(t, tok)
			wantStatus(t, w, http.StatusOK)
			var cred reqOpt
			if strategy == goauth.StrategyJWT {
				body := decode(t, w)
				if body["refresh_token"] == "" || body["access_token"] == "" {
					t.Fatalf("tokens = %v", body)
				}
				cred = withBearer(body["access_token"].(string))
			} else {
				cred = withCookie(sessionCookie(t, w))
			}
			me := decode(t, e.do(t, "GET", "/auth/me", nil, cred))
			if me["email"] != "ada@example.com" || len(me["roles"].([]any)) != 1 {
				t.Fatalf("/me = %v", me)
			}
			wantError(t, e.verifyMagicLink(t, tok), http.StatusBadRequest, "invalid_token")
		})
	}
}

func TestMagicLink_Rejections(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	// More links for one email than the default limit; limits are tested apart.
	e, m := resetEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Users = store
		c.RateLimits.EmailLinkPerEmail = limitsOff
	})
	ada := e.register(t, "ada@example.com")["user_id"].(string)

	wantError(t, e.verifyMagicLink(t, "made-up"), http.StatusBadRequest, "invalid_token")
	wantError(t, e.verifyMagicLink(t, ""), http.StatusBadRequest, "invalid_token")

	expired := linkToken(t, e.requestMagicLink(t, m, "ada@example.com")[0])
	e.clock.Advance(15 * time.Minute)
	wantError(t, e.verifyMagicLink(t, expired), http.StatusBadRequest, "invalid_token")

	// Tokens are bound to their flow.
	reset := linkToken(t, e.forgot(t, m, "ada@example.com")[0])
	wantError(t, e.verifyMagicLink(t, reset), http.StatusBadRequest, "invalid_token")
	magic := linkToken(t, e.requestMagicLink(t, m, "ada@example.com")[0])
	wantError(t, e.resetPassword(t, magic, newPassword), http.StatusBadRequest, "invalid_token")
	wantStatus(t, e.resetPassword(t, reset, newPassword), http.StatusNoContent)

	disabled := linkToken(t, e.requestMagicLink(t, m, "ada@example.com")[0])
	store.disabled[ada] = true
	wantError(t, e.verifyMagicLink(t, disabled), http.StatusBadRequest, "invalid_token")
}

// D17: each flow is enabled on its own.
func TestMagicLink_OnlyConfiguredFlowsHaveEndpoints(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, emailLinks(&recordingMailer{}, memory.NewOneTimeTokenStore()),
		func(c *goauth.Config) { c.PasswordReset = goauth.EmailLinkConfig{} })
	wantStatus(t, e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "a@example.com"}), http.StatusNotFound)
	wantStatus(t, e.do(t, "POST", "/auth/magic-link", map[string]string{"email": "a@example.com"}), http.StatusAccepted)
	if err := e.auth.RequestPasswordReset(context.Background(), "a@example.com"); !errors.Is(err, goauth.ErrNotEnabled) {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
}

// F8: both flows share the per-email limit.
func TestMagicLink_SharesEmailLimitWithReset(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	e.forgot(t, m, "ada@example.com")
	e.forgot(t, m, "ada@example.com")
	e.requestMagicLink(t, m, "ada@example.com")
	wantRateLimited(t, e.do(t, "POST", "/auth/magic-link", map[string]string{"email": "ada@example.com"}), "3600")
}

func TestMagicLink_Audit(t *testing.T) {
	sink := &recordingSink{}
	e, m := resetEnv(t, goauth.StrategyJWT, withAudit(sink))
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	tok := linkToken(t, e.requestMagicLink(t, m, "ada@example.com", client)[0])
	sink.take()
	e.requestMagicLink(t, m, "nobody@example.com", client)
	e.verifyMagicLink(t, "made-up", client)
	e.verifyMagicLink(t, tok, client)
	wantEvents(t, e, sink.take(),
		want{"magic_link.requested", "success", "", nil},
		want{"login.failure", "failure", "", map[string]string{"reason": "invalid_token", "method": "magic_link"}},
		want{"login.success", "success", ada, map[string]string{"strategy": "jwt", "method": "magic_link"}})
}

func TestMagicLink_GoAPI(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	ctx := context.Background()
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	if err := e.auth.RequestMagicLink(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	mails := m.take()
	if len(mails) != 1 || mails[0].Kind != goauth.EmailMagicLink ||
		!strings.HasPrefix(mails[0].URL, "https://app.example.com/magic?token=") ||
		!mails[0].ExpiresAt.Equal(e.clock.Now().Add(goauth.DefaultMagicLinkTTL)) {
		t.Fatalf("emails = %+v", mails)
	}
	id, err := e.auth.VerifyMagicLink(ctx, linkToken(t, mails[0]))
	if err != nil || id.UserID != ada || id.Email != "ada@example.com" {
		t.Fatalf("VerifyMagicLink = %+v, %v", id, err)
	}
	if _, err := e.auth.VerifyMagicLink(ctx, "made-up"); !errors.Is(err, goauth.ErrInvalidToken) {
		t.Fatalf("bad token: %v", err)
	}
	off := newEnv(t, goauth.StrategyCookie)
	if _, err := off.auth.VerifyMagicLink(ctx, "x"); !errors.Is(err, goauth.ErrNotEnabled) {
		t.Fatalf("magic link off: %v", err)
	}
}
