package goauth_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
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

// FR-37: OAuth state, codes, the PKCE verifier, exchange codes and link
// tickets never reach an audit event or a log line.
func TestNoOAuthSecretsInAuditEventsOrLogs(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			sink := &recordingSink{}
			e, p := oauthEnv(t, strategy, withAudit(sink), func(c *goauth.Config) {
				c.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
				c.RateLimits.OAuthPerIP = goauth.Limit{Requests: -1}
			})
			var secrets []string
			// run goes through one flow and keeps every secret it sees.
			run := func(path string, profile goauth.OAuthProfile, opts ...reqOpt) *httptest.ResponseRecorder {
				f := e.startOAuth(t, path, opts...)
				code, state := p.authorize(t, f.authURL, profile)
				secrets = append(secrets, code, state, f.cookie.Value)
				w := e.callback(t, "fake", url.Values{"code": {code}, "state": {state}}, append(opts, withCookie(f.cookie))...)
				// Replays fail and log nothing secret either.
				e.callback(t, "fake", url.Values{"code": {code}, "state": {state}}, withCookie(f.cookie))
				return w
			}

			w := run("/auth/oauth/fake/login", verified("42", "ada@example.com"))
			var cred reqOpt
			if strategy == goauth.StrategyJWT {
				frag, _ := url.ParseQuery(landing(t, w).Fragment)
				x := e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": frag.Get("code")})
				e.do(t, "POST", "/auth/oauth/fake/exchange", map[string]string{"code": frag.Get("code")})
				tok := decode(t, x)
				secrets = append(secrets, frag.Get("code"), tok["access_token"].(string), tok["refresh_token"].(string))
				cred = withBearer(tok["access_token"].(string))
			} else {
				c := sessionCookie(t, w)
				secrets = append(secrets, c.Value)
				cred = withCookie(c)
			}

			lw := e.do(t, "POST", "/auth/oauth/fake/link", nil, cred)
			linkPath := strings.TrimPrefix(decode(t, lw)["url"].(string), "https://api.example.com")
			secrets = append(secrets, strings.TrimPrefix(linkPath, "/auth/oauth/fake/login?link="))
			frag, _ := url.ParseQuery(landing(t, run(linkPath, verified("43", "ada.work@example.com"))).Fragment)
			secrets = append(secrets, frag.Get("link_code"))
			e.completeLink(t, frag.Get("link_code"), cred)
			e.completeLink(t, frag.Get("link_code"), cred)
			e.do(t, "GET", linkPath, nil)

			e.register(t, "bob@example.com")
			run("/auth/oauth/fake/login", verified("44", "bob@example.com"))
			p.err = errors.New("provider unreachable")
			run("/auth/oauth/fake/login", verified("45", "eve@example.com"))

			events := fmt.Sprintf("%+v", sink.take())
			if !strings.Contains(events, "oauth.link") || !strings.Contains(events, "account_exists") ||
				!strings.Contains(logs.String(), "provider unreachable") {
				t.Fatalf("flows did not run: events %s; logs %s", events, logs.String())
			}
			for _, s := range secrets {
				if s == "" {
					t.Fatal("empty secret collected")
				}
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

// FR-37: passkey sessions, challenges and credential data never reach an
// audit event or a log line.
func TestNoPasskeySecretsInAuditEventsOrLogs(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			sink := &recordingSink{}
			e := passkeyEnv(t, strategy, withAudit(sink), func(c *goauth.Config) {
				c.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
				c.RateLimits.PasskeyPerIP = goauth.Limit{Requests: -1}
			})
			e.register(t, "ada@example.com")
			cred := e.credFor(t, strategy, "ada@example.com")
			var secrets []string
			// ceremony runs one begin and finish, keeping the session and
			// challenge, and replays the finish.
			ceremony := func(kind string, resp func(challenge string) fakeResponse, opts ...reqOpt) *httptest.ResponseRecorder {
				session, options := e.begin(t, "/auth/passkeys/"+kind+"/begin", opts...)
				challenge := options["challenge"].(string)
				secrets = append(secrets, session, challenge)
				w := e.finish(t, "/auth/passkeys/"+kind+"/finish", session, resp(challenge), opts...)
				e.finish(t, "/auth/passkeys/"+kind+"/finish", session, resp(challenge), opts...)
				return w
			}

			const keyID = "credential-record-key-1"
			wantStatus(t, ceremony("register", func(c string) fakeResponse {
				return fakeResponse{ID: keyID, Challenge: c}
			}, cred), http.StatusCreated)
			ceremony("register", func(string) fakeResponse { return fakeResponse{ID: "key-2", Challenge: "wrong"} }, cred)
			handle := base64.RawURLEncoding.EncodeToString([]byte(e.me(t, cred)["user_id"].(string)))
			w := ceremony("login", func(c string) fakeResponse {
				return fakeResponse{ID: keyID, Challenge: c, UserHandle: handle, Counter: 1}
			})
			if strategy == goauth.StrategyJWT {
				tok := decode(t, w)
				secrets = append(secrets, tok["access_token"].(string), tok["refresh_token"].(string))
			} else {
				secrets = append(secrets, sessionCookie(t, w).Value)
			}
			ceremony("login", func(c string) fakeResponse { // a replayed counter: logged at Warn
				return fakeResponse{ID: keyID, Challenge: c, UserHandle: handle, Counter: 1}
			})

			events := fmt.Sprintf("%+v", sink.take())
			if !strings.Contains(events, "passkey.register") || !strings.Contains(events, "login.success") ||
				!strings.Contains(logs.String(), "possible cloned passkey") {
				t.Fatalf("flows did not run: events %s; logs %s", events, logs.String())
			}
			for _, s := range secrets {
				if strings.Contains(events, s) || strings.Contains(logs.String(), s) {
					t.Errorf("secret %q in events or logs", s)
				}
			}
		})
	}
}
