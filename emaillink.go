package goauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Kinds of email goauth asks the Mailer to send.
const (
	EmailPasswordReset = "password_reset"
	EmailMagicLink     = "magic_link"
)

// Email is a message for the Mailer to render and send. URL carries a
// single-use token: it is a secret and must not be logged.
type Email struct {
	To        string // normalized address of an existing account
	Kind      string // EmailPasswordReset or EmailMagicLink
	URL       string // the configured page URL with a "token" query parameter
	ExpiresAt time.Time
}

// Mailer sends the emails goauth needs. The application implements it, so
// it owns templates, language and the email provider.
type Mailer interface {
	Send(ctx context.Context, e Email) error
}

// EmailLinkConfig enables a flow that emails a single-use link. The flow
// is off, with no endpoints, while URL is empty.
type EmailLinkConfig struct {
	// URL is the application page the link opens, for example
	// "https://app.example.com/reset". goauth adds a "token" query
	// parameter; the page must POST that token to goauth, which never
	// consumes a token on a GET (mail scanners open links on their own).
	// It must be https, or http only for localhost.
	URL string
	// TTL is how long the link works. Zero means the flow's default.
	TTL time.Duration
}

// Defaults for EmailLinkConfig.TTL.
const (
	DefaultPasswordResetTTL = 30 * time.Minute
	DefaultMagicLinkTTL     = 15 * time.Minute
)

// maxBackgroundSends bounds the email sends running in the background.
const maxBackgroundSends = 16

// emailLink is a resolved EmailLinkConfig.
type emailLink struct {
	url *url.URL
	ttl time.Duration
}

func resolveEmailLink(name string, c EmailLinkConfig, defaultTTL time.Duration) (*emailLink, error) {
	if c.URL == "" {
		if c.TTL != 0 {
			return nil, fmt.Errorf("%w: %s.TTL is set but %s.URL is empty", ErrInvalidConfig, name, name)
		}
		return nil, nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: %s.URL %q must be an absolute URL", ErrInvalidConfig, name, c.URL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return nil, fmt.Errorf("%w: %s.URL must use https (http only for localhost)", ErrInvalidConfig, name)
		}
	default:
		return nil, fmt.Errorf("%w: %s.URL must use https", ErrInvalidConfig, name)
	}
	if u.Query().Has("token") {
		return nil, fmt.Errorf("%w: %s.URL already has a token parameter", ErrInvalidConfig, name)
	}
	if c.TTL < 0 {
		return nil, fmt.Errorf("%w: %s.TTL must not be negative", ErrInvalidConfig, name)
	}
	if c.TTL == 0 {
		c.TTL = defaultTTL
	}
	return &emailLink{url: u, ttl: c.TTL}, nil
}

// link returns the page URL with the token added.
func (l *emailLink) link(token string) string {
	u := *l.url
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String()
}

func (a *Auth) configureEmailLinks(cfg Config) error {
	var err error
	if a.reset, err = resolveEmailLink("PasswordReset", cfg.PasswordReset, DefaultPasswordResetTTL); err != nil {
		return err
	}
	if a.magic, err = resolveEmailLink("MagicLink", cfg.MagicLink, DefaultMagicLinkTTL); err != nil {
		return err
	}
	if a.reset == nil && a.magic == nil {
		return nil
	}
	if cfg.Mailer == nil || cfg.OneTimeTokens == nil {
		return fmt.Errorf("%w: PasswordReset and MagicLink need Mailer and OneTimeTokens", ErrInvalidConfig)
	}
	a.mailer, a.oneTime = cfg.Mailer, cfg.OneTimeTokens
	a.sendSlots = make(chan struct{}, maxBackgroundSends)
	return nil
}

// inBackground runs fn after the response, so its duration (a store
// write, an email) does not reveal whether an account exists. At most
// maxBackgroundSends run at once; beyond that the work is dropped and
// logged rather than queued without bound.
func (a *Auth) inBackground(r *http.Request, what string, fn func(ctx context.Context)) {
	select {
	case a.sendSlots <- struct{}{}:
	default:
		a.logger.WarnContext(r.Context(), "goauth: too many emails in flight, request dropped", "flow", what)
		return
	}
	a.background.Add(1)
	ctx := context.WithoutCancel(r.Context())
	go func() {
		defer func() { <-a.sendSlots; a.background.Done() }()
		fn(ctx)
	}()
}

// Flush waits until the emails being sent in the background are done, or
// ctx ends. Call it during graceful shutdown, after the HTTP server has
// stopped accepting requests.
func (a *Auth) Flush(ctx context.Context) error {
	done := make(chan struct{})
	go func() { a.background.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
