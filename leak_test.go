package goauth_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
)

// FR-37/E10: no password, session ID, refresh token or access token ever
// reaches an audit event or a log line, on success or failure paths.
func TestNoSecretsInAuditEventsOrLogs(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			sink := &recordingSink{}
			limiter := &recordingLimiter{decision: goauth.Decision{Allowed: true}}
			mailer := &recordingMailer{}
			e := newEnv(t, strategy, withAudit(sink), emailLinks(mailer, memory.NewOneTimeTokenStore()), func(c *goauth.Config) {
				c.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
				c.RateLimiter = limiter
			})
			e.protect("/admin", e.auth.RequireRole("admin"))
			const wrong = "wrong password 123"
			secrets := []string{testPassword, wrong}

			e.register(t, "ada@example.com")
			e.do(t, "POST", "/auth/register", map[string]string{"email": "ada@example.com", "password": testPassword})
			e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": wrong})
			w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": testPassword})
			wantStatus(t, w, http.StatusOK)

			var cred reqOpt
			var logoutBody any
			if strategy == goauth.StrategyJWT {
				tok := decode(t, w)
				access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)
				secrets = append(secrets, access, refresh)
				cred = withBearer(access)
				logoutBody = map[string]string{"refresh_token": refresh}
				e.do(t, "POST", "/auth/refresh", logoutBody)
				e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": refresh + "x"})
			} else {
				c := sessionCookie(t, w)
				secrets = append(secrets, c.Value)
				cred = withCookie(c)
			}
			e.do(t, "GET", "/auth/me", nil, cred)
			e.do(t, "GET", "/admin", nil, cred)

			// Email links: a reset (weak password first) and a magic link.
			reset := linkToken(t, e.forgot(t, mailer, "ada@example.com")[0])
			const weak = "Wk9#xQ" // below the minimum length
			e.resetPassword(t, reset, weak)
			e.resetPassword(t, reset, newPassword)
			e.resetPassword(t, reset, newPassword)
			magic := linkToken(t, e.requestMagicLink(t, mailer, "ada@example.com")[0])
			e.verifyMagicLink(t, magic)
			e.verifyMagicLink(t, magic)
			secrets = append(secrets, reset, magic, newPassword, weak)
			mailer.err = errors.New("mailer down")
			e.forgot(t, mailer, "ada@example.com")
			if strategy == goauth.StrategyCookie {
				cred = withCookie(e.loginCookieWith(t, "ada@example.com", newPassword))
			}

			// Failure paths that log: the limiter erroring, then denying.
			limiter.err = errors.New("limiter down")
			e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": wrong})
			limiter.err, limiter.decision = nil, goauth.Decision{}
			e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": newPassword})

			e.do(t, "POST", "/auth/logout", logoutBody, cred)

			events := fmt.Sprintf("%+v", sink.take())
			if !strings.Contains(events, "password.reset.completed") || !strings.Contains(events, "magic_link") ||
				!strings.Contains(logs.String(), "limiter down") || !strings.Contains(logs.String(), "mailer down") {
				t.Fatalf("flows did not run: events %s; logs %s", events, logs.String())
			}
			for _, s := range secrets {
				if strings.Contains(events, s) {
					t.Errorf("audit events contain a secret %q", s)
				}
				if strings.Contains(logs.String(), s) {
					t.Errorf("logs contain a secret %q", s)
				}
			}
		})
	}
}

func (e *env) loginCookieWith(t *testing.T, email, password string) *http.Cookie {
	t.Helper()
	w := e.do(t, "POST", "/auth/login", map[string]string{"email": email, "password": password})
	wantStatus(t, w, http.StatusOK)
	return sessionCookie(t, w)
}
