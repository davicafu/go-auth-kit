package goauth_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

// A password over the hasher's limit is rejected before the token is used.
func TestPasswordReset_TooLongPasswordKeepsToken(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])

	wantError(t, e.resetPassword(t, tok, strings.Repeat("a", 80)), http.StatusBadRequest, "password_too_long")
	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusNoContent)
}

// FR-28: a reset also ends pending magic links, which would otherwise
// still sign in.
func TestPasswordReset_EndsMagicLinks(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	magic := linkToken(t, e.requestMagicLink(t, m, "ada@example.com")[0])
	reset := linkToken(t, e.forgot(t, m, "ada@example.com")[0])

	wantStatus(t, e.resetPassword(t, reset, newPassword), http.StatusNoContent)
	wantError(t, e.verifyMagicLink(t, magic), http.StatusBadRequest, "invalid_token")
}

type failingSessions struct{ *memory.SessionStore }

func (failingSessions) DeleteAllForUser(context.Context, string) error {
	return errors.New("store down")
}

// When ending the sessions fails, the password is not changed, so a
// reset never leaves a new password with the old sessions alive.
func TestPasswordReset_RevocationFailureKeepsOldPassword(t *testing.T) {
	e, m := resetEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Sessions = failingSessions{memory.NewSessionStore()}
	})
	e.register(t, "ada@example.com")
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])

	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusInternalServerError)
	wantStatus(t, e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": newPassword}), http.StatusUnauthorized)
}

// racingUsers rehashes the stored password right before the first
// UpdatePasswordHash, like a concurrent login with an outdated cost.
type racingUsers struct {
	*memory.UserStore
	once sync.Once
}

func (s *racingUsers) UpdatePasswordHash(ctx context.Context, id, oldHash, newHash string, at time.Time) error {
	s.once.Do(func() {
		_ = s.UserStore.UpdatePasswordHash(ctx, id, oldHash, oldHash+"x", at)
	})
	return s.UserStore.UpdatePasswordHash(ctx, id, oldHash, newHash, at)
}

func TestPasswordReset_ConcurrentRehash(t *testing.T) {
	users := &racingUsers{UserStore: memory.NewUserStore()}
	e, m := resetEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Users = users })
	e.register(t, "ada@example.com")
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])

	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusNoContent)
	wantStatus(t, e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": newPassword}), http.StatusOK)
}

type funcMailer func(context.Context, goauth.Email) error

func (f funcMailer) Send(ctx context.Context, e goauth.Email) error { return f(ctx, e) }

// Background sends get a deadline, so a hung Mailer cannot hold a slot
// forever.
func TestEmailLink_BackgroundSendHasDeadline(t *testing.T) {
	var hasDeadline bool
	mailer := funcMailer(func(ctx context.Context, _ goauth.Email) error {
		_, hasDeadline = ctx.Deadline()
		return nil
	})
	e := newEnv(t, goauth.StrategyCookie, emailLinks(mailer, memory.NewOneTimeTokenStore()))
	e.register(t, "ada@example.com")
	wantStatus(t, e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "ada@example.com"}), http.StatusAccepted)
	e.flush(t)
	if !hasDeadline {
		t.Fatal("background send has no deadline")
	}
}

// A panicking Mailer is logged and its slot released; it does not crash
// the process.
func TestEmailLink_BackgroundPanicIsRecovered(t *testing.T) {
	var logs bytes.Buffer
	mailer := funcMailer(func(context.Context, goauth.Email) error { panic("template missing") })
	e := newEnv(t, goauth.StrategyCookie, emailLinks(mailer, memory.NewOneTimeTokenStore()), func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		c.RateLimits.EmailLinkPerIP, c.RateLimits.EmailLinkPerEmail = limitsOff, limitsOff
	})
	e.register(t, "ada@example.com")
	for range 20 {
		wantStatus(t, e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "ada@example.com"}), http.StatusAccepted)
		e.flush(t)
	}
	out := logs.String()
	if strings.Count(out, "template missing") != 20 || strings.Contains(out, "too many emails in flight") {
		t.Fatalf("logs = %s", out)
	}
}

// Flush may run while requests are still being served.
func TestEmailLink_FlushDuringRequests(t *testing.T) {
	e, _ := resetEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.RateLimits.EmailLinkPerIP, c.RateLimits.EmailLinkPerEmail = limitsOff, limitsOff
	})
	e.register(t, "ada@example.com")
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			e.do(t, "POST", "/auth/password/forgot", map[string]string{"email": "ada@example.com"})
		}
	})
	for range 200 {
		e.flush(t)
	}
	wg.Wait()
	e.flush(t)
}

// hookUsers runs before once, right before the first password update.
type hookUsers struct {
	*memory.UserStore
	once   sync.Once
	before func()
}

func (s *hookUsers) UpdatePasswordHash(ctx context.Context, id, oldHash, newHash string, at time.Time) error {
	s.once.Do(s.before)
	return s.UserStore.UpdatePasswordHash(ctx, id, oldHash, newHash, at)
}

// A session opened with the old password while the reset runs is ended
// too.
func TestPasswordReset_EndsSessionOpenedDuringReset(t *testing.T) {
	users := &hookUsers{UserStore: memory.NewUserStore()}
	e, m := resetEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Users = users })
	e.register(t, "ada@example.com")
	var late *http.Cookie
	users.before = func() { late = e.loginCookie(t, "ada@example.com") }
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])

	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusNoContent)
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(late)), http.StatusUnauthorized)
}
