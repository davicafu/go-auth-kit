package goauth_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

const newPassword = "brand new secret"

// resetEnv is an env with email links on and a recording mailer.
func resetEnv(t *testing.T, strategy goauth.Strategy, mutate ...func(*goauth.Config)) (*env, *recordingMailer) {
	t.Helper()
	m := &recordingMailer{}
	e := newEnv(t, strategy, append([]func(*goauth.Config){emailLinks(m, memory.NewOneTimeTokenStore())}, mutate...)...)
	return e, m
}

func (e *env) flush(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.auth.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
}

func linkToken(t *testing.T, mail goauth.Email) string {
	t.Helper()
	u, err := url.Parse(mail.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("token")
}

// forgot requests a reset link for email and returns the emails sent.
func (e *env) forgot(t *testing.T, m *recordingMailer, email string, opts ...reqOpt) []goauth.Email {
	t.Helper()
	w := e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": email}, opts...)
	wantStatus(t, w, http.StatusAccepted)
	if w.Body.Len() != 0 {
		t.Fatalf("forgot body = %q, want empty", w.Body.String())
	}
	e.flush(t)
	return m.take()
}

func (e *env) resetPassword(t *testing.T, token, password string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, "POST", "/auth/password/reset", map[string]string{"token": token, "password": password})
}

// FR-25/FR-26: forgot answers the same for every email; only an existing,
// enabled account gets a link, which expires after 30 minutes.
func TestPasswordReset_Forgot(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e, m := resetEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Users = store })
	e.register(t, "ada@example.com")
	bob := e.register(t, "bob@example.com")["user_id"].(string)
	store.disabled[bob] = true

	mails := e.forgot(t, m, "  ADA@example.com")
	if len(mails) != 1 {
		t.Fatalf("emails = %+v, want 1", mails)
	}
	got := mails[0]
	if got.To != "ada@example.com" || got.Kind != goauth.EmailPasswordReset ||
		!strings.HasPrefix(got.URL, "https://app.example.com/reset?token=") ||
		!got.ExpiresAt.Equal(e.clock.Now().Add(30*time.Minute)) || len(linkToken(t, got)) < 40 {
		t.Fatalf("email = %+v", got)
	}
	for _, email := range []string{"nobody@example.com", "not-an-email", "bob@example.com"} {
		if mails := e.forgot(t, m, email); len(mails) != 0 {
			t.Fatalf("%s: emails = %+v, want none", email, mails)
		}
	}
}

// FR-26/FR-28: a reset changes the password, works once, invalidates the
// user's other reset links and ends every session or refresh token.
func TestPasswordReset_Reset(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e, m := resetEnv(t, strategy)
			e.register(t, "ada@example.com")
			var stillValid func() int
			if strategy == goauth.StrategyJWT {
				_, refresh := e.loginJWT(t, "ada@example.com")
				stillValid = func() int {
					return e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": refresh}).Code
				}
			} else {
				c := e.loginCookie(t, "ada@example.com")
				stillValid = func() int { return e.do(t, "GET", "/app", nil, withCookie(c)).Code }
			}
			first := linkToken(t, e.forgot(t, m, "ada@example.com")[0])
			second := linkToken(t, e.forgot(t, m, "ada@example.com")[0])

			wantStatus(t, e.resetPassword(t, second, newPassword), http.StatusNoContent)

			wantStatus(t, e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": testPassword}), http.StatusUnauthorized)
			wantStatus(t, e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": newPassword}), http.StatusOK)
			if code := stillValid(); code != http.StatusUnauthorized {
				t.Fatalf("old session or refresh token still works: %d", code)
			}
			wantError(t, e.resetPassword(t, second, "another new secret"), http.StatusBadRequest, "invalid_token")
			wantError(t, e.resetPassword(t, first, "another new secret"), http.StatusBadRequest, "invalid_token")
		})
	}
}

// A weak password is rejected before the token is used, so the link still
// works; an expired or unknown token is invalid.
func TestPasswordReset_Rejections(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])

	wantError(t, e.resetPassword(t, tok, "short"), http.StatusBadRequest, "password_too_short")
	wantError(t, e.resetPassword(t, "made-up", newPassword), http.StatusBadRequest, "invalid_token")
	wantError(t, e.resetPassword(t, "", newPassword), http.StatusBadRequest, "invalid_token")

	e.clock.Advance(30 * time.Minute)
	wantError(t, e.resetPassword(t, tok, newPassword), http.StatusBadRequest, "invalid_token")
}

func TestPasswordReset_DisabledAccountCannotReset(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e, m := resetEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Users = store })
	id := e.register(t, "ada@example.com")["user_id"].(string)
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])
	store.disabled[id] = true
	wantError(t, e.resetPassword(t, tok, newPassword), http.StatusBadRequest, "invalid_token")
}

// F5: at most 16 sends run at once; beyond that requests are dropped and
// logged. Mailer failures are logged.
func TestPasswordReset_BackgroundSends(t *testing.T) {
	var logs bytes.Buffer
	m := &recordingMailer{block: make(chan struct{}), err: errors.New("smtp down")}
	e := newEnv(t, goauth.StrategyCookie, emailLinks(m, memory.NewOneTimeTokenStore()), func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		c.RateLimits.EmailLinkPerIP, c.RateLimits.EmailLinkPerEmail = limitsOff, limitsOff
	})
	e.register(t, "ada@example.com")
	for range 17 {
		wantStatus(t, e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "ada@example.com"}), http.StatusAccepted)
	}
	close(m.block)
	e.flush(t)
	if n := len(m.take()); n != 16 {
		t.Fatalf("%d emails sent, want 16", n)
	}
	out := logs.String()
	if strings.Count(out, "too many emails in flight") != 1 || strings.Count(out, "smtp down") != 16 {
		t.Fatalf("logs = %s", out)
	}
}

func TestPasswordReset_RateLimits(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie, withLimits(goauth.RateLimits{
		EmailLinkPerIP: goauth.Limit{Requests: 2, Window: time.Hour}, EmailLinkPerEmail: limitsOff,
		TokenUsePerIP: goauth.Limit{Requests: 1, Window: time.Minute},
	}))
	e.forgot(t, m, "a@example.com")
	e.forgot(t, m, "b@example.com")
	wantRateLimited(t, e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "c@example.com"}), "3600")
	e.resetPassword(t, "x", newPassword)
	wantRateLimited(t, e.resetPassword(t, "x", newPassword), "60")
}

// E3-style defaults: 3 links per email per hour, 10 per IP per hour.
func TestPasswordReset_DefaultLimits(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	for i := range 3 {
		e.forgot(t, m, "ada@example.com", withRemoteAddr("198.51.100."+string(rune('1'+i))+":1"))
	}
	wantRateLimited(t, e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "ada@example.com"},
		withRemoteAddr("198.51.100.9:1")), "3600")
	for i := range 10 {
		e.forgot(t, m, "u"+string(rune('a'+i))+"@example.com")
	}
	wantRateLimited(t, e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "z@example.com"}), "3600")
}

func TestPasswordReset_Audit(t *testing.T) {
	sink := &recordingSink{}
	e, m := resetEnv(t, goauth.StrategyJWT, withAudit(sink))
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	sink.take()
	tok := linkToken(t, e.forgot(t, m, "ada@example.com", client)[0])
	e.forgot(t, m, "nobody@example.com", client)
	wantEvents(t, e, sink.take(),
		want{"password.reset.requested", "success", ada, nil},
		want{"password.reset.requested", "success", "", nil})

	e.do(t, "POST", "/auth/password/reset", map[string]string{"token": "made-up", "password": newPassword}, client)
	e.do(t, "POST", "/auth/password/reset", map[string]string{"token": tok, "password": newPassword}, client)
	wantEvents(t, e, sink.take(),
		want{"password.reset.completed", "failure", "", map[string]string{"reason": "invalid_token"}},
		want{"password.reset.completed", "success", ada, nil},
		want{"token.revoke", "success", ada, map[string]string{"reason": "password_reset"}})
}

// The Go API, for apps that build their own flow.
func TestPasswordReset_GoAPI(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	ctx := context.Background()
	e.register(t, "ada@example.com")
	if err := e.auth.RequestPasswordReset(ctx, "not-an-email"); !errors.Is(err, goauth.ErrInvalidEmail) {
		t.Fatalf("invalid email: %v", err)
	}
	if err := e.auth.RequestPasswordReset(ctx, "nobody@example.com"); err != nil {
		t.Fatalf("unknown email: %v", err)
	}
	if err := e.auth.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	mails := m.take() // synchronous: no Flush needed
	if len(mails) != 1 {
		t.Fatalf("emails = %+v", mails)
	}
	if err := e.auth.ResetPassword(ctx, "made-up", newPassword); !errors.Is(err, goauth.ErrInvalidToken) {
		t.Fatalf("bad token: %v", err)
	}
	if err := e.auth.ResetPassword(ctx, linkToken(t, mails[0]), newPassword); err != nil {
		t.Fatal(err)
	}

	off := newEnv(t, goauth.StrategyCookie)
	if err := off.auth.RequestPasswordReset(ctx, "ada@example.com"); !errors.Is(err, goauth.ErrNotEnabled) {
		t.Fatalf("reset off: %v", err)
	}
}
