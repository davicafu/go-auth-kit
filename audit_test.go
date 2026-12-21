package goauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

// recordingSink keeps every event it receives.
type recordingSink struct {
	mu     sync.Mutex
	events []goauth.AuditEvent
}

func (s *recordingSink) Record(_ context.Context, e goauth.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
}

// take returns the events recorded since the last call.
func (s *recordingSink) take() []goauth.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.events
	s.events = nil
	return out
}

func withAudit(sink goauth.AuditSink) func(*goauth.Config) {
	return func(c *goauth.Config) { c.Audit = sink }
}

// client marks requests the way a real client would, so every event can
// be checked for IP, user agent and request ID.
func client(r *http.Request) {
	r.RemoteAddr = "198.51.100.20:4000"
	r.Header.Set("User-Agent", "test-agent")
	r.Header.Set("X-Request-ID", "req-1")
}

// want is the part of an event that varies per flow.
type want struct {
	typ, outcome, userID string
	meta                 map[string]string
}

func wantEvents(t *testing.T, e *env, got []goauth.AuditEvent, wants ...want) {
	t.Helper()
	if len(got) != len(wants) {
		t.Fatalf("got %d events %+v, want %d", len(got), got, len(wants))
	}
	for i, w := range wants {
		g := got[i]
		if g.Type != w.typ || g.Outcome != w.outcome || g.UserID != w.userID {
			t.Errorf("event %d = %s/%s user %q, want %s/%s user %q", i, g.Type, g.Outcome, g.UserID, w.typ, w.outcome, w.userID)
		}
		if w.meta == nil {
			w.meta = map[string]string{}
		}
		if g.Metadata == nil {
			g.Metadata = map[string]string{}
		}
		if !maps.Equal(g.Metadata, w.meta) {
			t.Errorf("event %d (%s) metadata = %v, want %v", i, g.Type, g.Metadata, w.meta)
		}
		if !g.Time.Equal(e.clock.Now()) || g.IP != "198.51.100.20" || g.UserAgent != "test-agent" || g.RequestID != "req-1" {
			t.Errorf("event %d (%s) context = %v %q %q %q", i, g.Type, g.Time, g.IP, g.UserAgent, g.RequestID)
		}
	}
}

// FR-35/FR-36/FR-15: both strategies emit the same events with the same
// fields.
func TestAudit_Flows(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			sink := &recordingSink{}
			e := newEnv(t, strategy, withAudit(sink))
			e.protect("/admin", e.auth.RequireRole("admin"))
			creds := func(email, password string) map[string]string {
				return map[string]string{"email": email, "password": password}
			}

			w := e.do(t, "POST", "/auth/register", creds("ada@example.com", testPassword), client)
			wantStatus(t, w, http.StatusCreated)
			ada := decode(t, w)["user_id"].(string)
			e.do(t, "POST", "/auth/register", creds("ada@example.com", testPassword), client)
			wantEvents(t, e, sink.take(),
				want{"register", "success", ada, nil},
				want{"register", "failure", "", map[string]string{"reason": "email_taken"}})

			e.do(t, "POST", "/auth/login", creds("nobody@example.com", testPassword), client)
			e.do(t, "POST", "/auth/login", creds("ada@example.com", "wrong password"), client)
			w = e.do(t, "POST", "/auth/login", creds("ada@example.com", testPassword), client)
			wantStatus(t, w, http.StatusOK)
			wantEvents(t, e, sink.take(),
				want{"login.failure", "failure", "", nil},
				want{"login.failure", "failure", ada, nil},
				want{"login.success", "success", ada, map[string]string{"strategy": name, "method": "password"}})

			var cred reqOpt
			var logoutBody any
			if strategy == goauth.StrategyJWT {
				tok := decode(t, w)
				cred = withBearer(tok["access_token"].(string))
				logoutBody = map[string]string{"refresh_token": tok["refresh_token"].(string)}
				wantStatus(t, e.do(t, "POST", "/auth/refresh", logoutBody, client), http.StatusOK)
				wantEvents(t, e, sink.take(), want{"token.refresh", "success", ada, nil})
			} else {
				cred = withCookie(sessionCookie(t, w))
			}

			wantStatus(t, e.do(t, "GET", "/admin", nil, cred, client), http.StatusForbidden)
			wantEvents(t, e, sink.take(), want{"authz.denied", "denied", ada,
				map[string]string{"required_roles": "admin", "method": "GET", "path": "/admin"}})

			wantStatus(t, e.do(t, "POST", "/auth/logout-all", nil, cred, client), http.StatusNoContent)
			wantEvents(t, e, sink.take(), want{"logout", "success", ada, map[string]string{"scope": "all"}})

			w = e.do(t, "POST", "/auth/login", creds("ada@example.com", testPassword), client)
			if strategy == goauth.StrategyJWT {
				logoutBody = map[string]string{"refresh_token": decode(t, w)["refresh_token"].(string)}
			} else {
				cred = withCookie(sessionCookie(t, w))
			}
			sink.take()
			wantStatus(t, e.do(t, "POST", "/auth/logout", logoutBody, cred, client), http.StatusNoContent)
			wantEvents(t, e, sink.take(), want{"logout", "success", ada, map[string]string{"scope": "current"}})
		})
	}
}

func TestAudit_RegisterFailureReasons(t *testing.T) {
	sink := &recordingSink{}
	e := newEnv(t, goauth.StrategyCookie, withAudit(sink))
	e.do(t, "POST", "/auth/register", map[string]string{"email": "not-an-email", "password": testPassword}, client)
	e.do(t, "POST", "/auth/register", map[string]string{"email": "ada@example.com", "password": "short"}, client)
	wantEvents(t, e, sink.take(),
		want{"register", "failure", "", map[string]string{"reason": "invalid_email"}},
		want{"register", "failure", "", map[string]string{"reason": "weak_password"}})
}

func TestAudit_RefreshFailureReasons(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	sink := &recordingSink{}
	e := newEnv(t, goauth.StrategyJWT, withAudit(sink), func(c *goauth.Config) { c.Users = store })
	refresh := func(tok string) {
		t.Helper()
		wantStatus(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": tok}, client), http.StatusUnauthorized)
	}
	ada := e.register(t, "ada@example.com")["user_id"].(string)
	_, revoked := e.loginJWT(t, "ada@example.com")
	_, expired := e.loginJWT(t, "ada@example.com")
	e.do(t, "POST", "/auth/logout", map[string]string{"refresh_token": revoked})
	sink.take()

	refresh("bogus")
	refresh(revoked)
	store.disabled[ada] = true
	refresh(expired)
	wantEvents(t, e, sink.take(),
		want{"token.refresh", "failure", "", map[string]string{"reason": "invalid"}},
		want{"token.refresh", "failure", ada, map[string]string{"reason": "revoked"}},
		want{"token.refresh", "failure", ada, map[string]string{"reason": "disabled"}})

	store.disabled[ada] = false
	e.clock.Advance(goauth.DefaultRefreshTTL)
	refresh(expired)
	wantEvents(t, e, sink.take(), want{"token.refresh", "failure", ada, map[string]string{"reason": "expired"}})
}

// FR-32: a blocked request emits ratelimit.exceeded and nothing else.
func TestAudit_RateLimitExceeded(t *testing.T) {
	sink := &recordingSink{}
	e := newEnv(t, goauth.StrategyCookie, withAudit(sink), withLimits(goauth.RateLimits{
		LoginPerIP: goauth.Limit{Requests: 1, Window: time.Minute}, LoginPerEmail: goauth.Limit{Requests: 1, Window: time.Minute},
	}))
	body := map[string]string{"email": "ada@example.com", "password": testPassword}
	e.do(t, "POST", "/auth/login", body, client)
	sink.take()
	wantStatus(t, e.do(t, "POST", "/auth/login", body, client), http.StatusTooManyRequests)
	wantStatus(t, e.do(t, "POST", "/auth/login", body, client, withRemoteAddr("198.51.100.21:1")), http.StatusTooManyRequests)
	got := sink.take()
	wantEvents(t, e, got[:1], want{"ratelimit.exceeded", "denied", "", map[string]string{"endpoint": "login", "key": "ip"}})
	if len(got) != 2 || got[1].Type != "ratelimit.exceeded" || got[1].Metadata["key"] != "email" {
		t.Fatalf("second event = %+v", got[1:])
	}
}

// E8: the default request ID is X-Request-ID, cut to 128 printable bytes;
// Config.RequestID replaces it.
func TestAudit_RequestID(t *testing.T) {
	sink := &recordingSink{}
	e := newEnv(t, goauth.StrategyCookie, withAudit(sink))
	e.do(t, "POST", "/auth/login", map[string]string{"email": "a@example.com", "password": "x"},
		withHeader("X-Request-ID", "ab\ncd\x7f"+strings.Repeat("x", 200)))
	got := sink.take()[0].RequestID
	if want := "abcd" + strings.Repeat("x", 124); got != want {
		t.Fatalf("RequestID = %q, want %q", got, want)
	}

	e = newEnv(t, goauth.StrategyCookie, withAudit(sink), func(c *goauth.Config) {
		c.RequestID = func(r *http.Request) string { return r.Header.Get("Trace") }
	})
	e.do(t, "POST", "/auth/login", map[string]string{"email": "a@example.com", "password": "x"}, withHeader("Trace", "t-1"))
	if got := sink.take()[0].RequestID; got != "t-1" {
		t.Fatalf("custom RequestID = %q", got)
	}
}

// FR-34: the slog sink writes one Info record per event, at the event's time.
func TestSlogAuditSink(t *testing.T) {
	var buf bytes.Buffer
	sink := goauth.NewSlogAuditSink(slog.New(slog.NewJSONHandler(&buf, nil)))
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	sink.Record(context.Background(), goauth.AuditEvent{
		Time: at, Type: "login.success", Outcome: "success", UserID: "u1", IP: "192.0.2.1",
		UserAgent: "ua", RequestID: "r1", Metadata: map[string]string{"strategy": "jwt"},
	})
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	wantFields := map[string]any{
		"time": "2026-03-01T12:00:00Z", "level": "INFO", "msg": "goauth.audit", "event": "login.success",
		"outcome": "success", "user_id": "u1", "ip": "192.0.2.1", "user_agent": "ua", "request_id": "r1",
		"metadata": map[string]any{"strategy": "jwt"},
	}
	for k, v := range wantFields {
		if gv, _ := json.Marshal(got[k]); string(gv) != mustJSON(v) {
			t.Errorf("%s = %s, want %s", k, gv, mustJSON(v))
		}
	}
	if keys := slices.Sorted(maps.Keys(got)); len(keys) != len(wantFields) {
		t.Errorf("fields = %v", keys)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// An account whose stored hash cannot be used (for example one without a
// password) still names the account in login.failure.
func TestAudit_LoginFailureWithUnusableHash(t *testing.T) {
	sink := &recordingSink{}
	e := newEnv(t, goauth.StrategyCookie, withAudit(sink))
	now := e.clock.Now()
	if err := e.users.Create(context.Background(), goauth.User{ID: "u-nopass", Email: "ext@example.com",
		CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	e.do(t, "POST", "/auth/login", map[string]string{"email": "ext@example.com", "password": testPassword}, client)
	wantEvents(t, e, sink.take(), want{"login.failure", "failure", "u-nopass", nil})
}

// A logout that ends nothing (an unknown cookie or token) is not an event.
func TestAudit_LogoutOfNothingIsNotRecorded(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			sink := &recordingSink{}
			e := newEnv(t, strategy, withAudit(sink))
			var body any
			opt := withCookie(&http.Cookie{Name: goauth.DefaultCookieName, Value: "made-up",
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			if strategy == goauth.StrategyJWT {
				body = map[string]string{"refresh_token": "made-up"}
			}
			wantStatus(t, e.do(t, "POST", "/auth/logout", body, opt), http.StatusNoContent)
			if got := sink.take(); len(got) != 0 {
				t.Fatalf("events = %+v, want none", got)
			}
		})
	}
}

func TestSlogAuditSinkWithNilLoggerUsesDefault(*testing.T) {
	goauth.NewSlogAuditSink(nil).Record(context.Background(), goauth.AuditEvent{Type: "login.success"})
}
