package goauth_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

// recordingMailer keeps every email it is asked to send.
type recordingMailer struct {
	mu     sync.Mutex
	emails []goauth.Email
	err    error
	block  chan struct{} // when set, Send waits on it
}

func (m *recordingMailer) Send(_ context.Context, e goauth.Email) error {
	if m.block != nil {
		<-m.block
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.emails = append(m.emails, e)
	return m.err
}

func (m *recordingMailer) take() []goauth.Email {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.emails
	m.emails = nil
	return out
}

func emailLinks(mailer goauth.Mailer, tokens goauth.OneTimeTokenStore) func(*goauth.Config) {
	return func(c *goauth.Config) {
		c.Mailer, c.OneTimeTokens = mailer, tokens
		c.PasswordReset = goauth.EmailLinkConfig{URL: "https://app.example.com/reset"}
		c.MagicLink = goauth.EmailLinkConfig{URL: "https://app.example.com/magic"}
	}
}

func TestNewRejectsInvalidEmailLinkConfig(t *testing.T) {
	mailer, tokens := &recordingMailer{}, memory.NewOneTimeTokenStore()
	cases := map[string]func(*goauth.Config){
		"reset without mailer": func(c *goauth.Config) {
			c.OneTimeTokens, c.PasswordReset.URL = tokens, "https://app.example.com/reset"
		},
		"magic link without token store": func(c *goauth.Config) {
			c.Mailer, c.MagicLink.URL = mailer, "https://app.example.com/magic"
		},
		"relative URL": func(c *goauth.Config) { emailLinks(mailer, tokens)(c); c.PasswordReset.URL = "/reset" },
		"plain http": func(c *goauth.Config) {
			emailLinks(mailer, tokens)(c)
			c.MagicLink.URL = "http://app.example.com/magic"
		},
		"other scheme":    func(c *goauth.Config) { emailLinks(mailer, tokens)(c); c.MagicLink.URL = "javascript://x/%0aalert(1)" },
		"negative TTL":    func(c *goauth.Config) { emailLinks(mailer, tokens)(c); c.PasswordReset.TTL = -time.Minute },
		"TTL without URL": func(c *goauth.Config) { c.Mailer, c.OneTimeTokens = mailer, tokens; c.MagicLink.TTL = time.Minute },
		"URL with token param": func(c *goauth.Config) {
			emailLinks(mailer, tokens)(c)
			c.PasswordReset.URL = "https://a.example.com/r?token=x"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
			mutate(&cfg)
			if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestNewAcceptsEmailLinkConfig(t *testing.T) {
	for name, url := range map[string]string{
		"https": "https://app.example.com/reset?lang=es", "http localhost": "http://localhost:3000/reset",
		"http loopback": "http://127.0.0.1:3000/reset",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
			emailLinks(&recordingMailer{}, memory.NewOneTimeTokenStore())(&cfg)
			cfg.PasswordReset.URL = url
			if _, err := goauth.New(cfg); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// D17: a flow that is not configured has no endpoints.
func TestEmailLinkEndpointsAbsentWhenOff(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	for _, path := range []string{"/auth/password/forgot", "/auth/password/reset", "/auth/magic-link", "/auth/magic-link/verify"} {
		wantStatus(t, e.do(t, "POST", path, map[string]string{}), http.StatusNotFound)
	}
}
