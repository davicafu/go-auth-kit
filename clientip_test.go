package goauth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

func withRemoteAddr(addr string) reqOpt { return func(r *http.Request) { r.RemoteAddr = addr } }

func withForwardedFor(values ...string) reqOpt {
	return func(r *http.Request) {
		for _, v := range values {
			r.Header.Add("X-Forwarded-For", v)
		}
	}
}

// FR-33: the client IP recorded with a session comes from X-Forwarded-For
// only through trusted proxies, so a client cannot choose its own IP.
func TestClientIPResolution(t *testing.T) {
	trusted := []string{"10.0.0.0/8", "2001:db8:ffff::1", "192.168.1.1", "::ffff:172.16.0.0/108"}
	tests := []struct {
		name    string
		trusted []string
		remote  string
		xff     []string
		want    string
	}{
		{"no trusted proxies ignores the header", nil, "192.0.2.1:1234", []string{"203.0.113.5"}, "192.0.2.1"},
		{"untrusted peer ignores the header", trusted, "192.0.2.1:1234", []string{"203.0.113.5"}, "192.0.2.1"},
		{"trusted peer without a header", trusted, "10.0.0.1:1234", nil, "10.0.0.1"},
		{"trusted peer", trusted, "10.0.0.1:1234", []string{"203.0.113.5"}, "203.0.113.5"},
		{"spoofed entry before the real client", trusted, "10.0.0.1:1234", []string{"6.6.6.6, 203.0.113.5"}, "203.0.113.5"},
		{"several trusted hops", trusted, "10.0.0.1:1234", []string{"203.0.113.5, 10.0.0.2"}, "203.0.113.5"},
		{"several header lines", trusted, "10.0.0.1:1234", []string{"6.6.6.6", "203.0.113.5"}, "203.0.113.5"},
		{"malformed entry stops at the last trusted hop", trusted, "10.0.0.1:1234", []string{"203.0.113.5, bogus, 10.0.0.2"}, "10.0.0.2"},
		{"only trusted hops", trusted, "10.0.0.1:1234", []string{"10.0.0.3"}, "10.0.0.3"},
		{"IPv6 peer", nil, "[2001:db8::1]:443", nil, "2001:db8::1"},
		{"bare trusted IPv6 address", trusted, "[2001:db8:ffff::1]:443", []string{"203.0.113.5"}, "203.0.113.5"},
		{"bare address trusts only itself", trusted, "192.168.1.2:1234", []string{"203.0.113.5"}, "192.168.1.2"},
		{"IPv4-mapped peer is recorded as IPv4", nil, "[::ffff:192.0.2.1]:1234", nil, "192.0.2.1"},
		{"entry with a port", trusted, "10.0.0.1:1234", []string{"203.0.113.5:51234"}, "203.0.113.5"},
		{"bracketed IPv6 entry with a port", trusted, "10.0.0.1:1234", []string{"[2001:db8::5]:443"}, "2001:db8::5"},
		{"IPv4-mapped trusted prefix", trusted, "172.16.0.1:1234", []string{"203.0.113.5"}, "203.0.113.5"},
		{"IPv4-mapped trusted peer", trusted, "[::ffff:10.0.0.1]:1234", []string{"203.0.113.5"}, "203.0.113.5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.TrustedProxies = tt.trusted })
			e.register(t, "ada@example.com")
			w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": testPassword},
				withRemoteAddr(tt.remote), withForwardedFor(tt.xff...))
			wantStatus(t, w, http.StatusOK)
			sum := sha256.Sum256([]byte(sessionCookie(t, w).Value))
			s, err := e.sessions.Get(context.Background(), hex.EncodeToString(sum[:]))
			if err != nil {
				t.Fatal(err)
			}
			if s.IP != tt.want {
				t.Fatalf("IP = %q, want %q", s.IP, tt.want)
			}
		})
	}
}

func TestNewRejectsInvalidTrustedProxies(t *testing.T) {
	for _, p := range []string{"", "10.0.0.0/33", "not-an-ip"} {
		cfg := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
		cfg.TrustedProxies = []string{p}
		if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
			t.Fatalf("TrustedProxies %q: got %v, want ErrInvalidConfig", p, err)
		}
	}
}

// Without TrustedProxies, an X-Forwarded-For header means a proxy that is
// not configured: every client would share its IP and rate limits. It is
// logged once.
func TestUntrustedForwardedForIsLoggedOnce(t *testing.T) {
	var logs bytes.Buffer
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	for range 2 {
		e.do(t, "POST", "/auth/login", map[string]string{"email": "a@example.com", "password": "x"},
			withForwardedFor("203.0.113.5"))
	}
	if n := strings.Count(logs.String(), "TrustedProxies"); n != 1 {
		t.Fatalf("warning logged %d times, want 1: %s", n, logs.String())
	}
}
