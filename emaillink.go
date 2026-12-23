package goauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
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
	u, err := parseHTTPSURL(name+".URL", c.URL)
	if err != nil {
		return nil, err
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

// parseHTTPSURL parses a configured absolute URL, which must use https,
// or http only for localhost.
func parseHTTPSURL(field, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: %s %q must be an absolute URL", ErrInvalidConfig, field, raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLocalhost(u) {
			return nil, fmt.Errorf("%w: %s must use https (http only for localhost)", ErrInvalidConfig, field)
		}
	default:
		return nil, fmt.Errorf("%w: %s must use https", ErrInvalidConfig, field)
	}
	return u, nil
}

func isLocalhost(u *url.URL) bool {
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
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
	if !a.passwordOff {
		if a.reset, err = resolveEmailLink("PasswordReset", cfg.PasswordReset, DefaultPasswordResetTTL); err != nil {
			return err
		}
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

// backgroundSendTimeout bounds one background send (lookup, token, Mailer),
// so a hung Mailer or store cannot hold a slot forever.
const backgroundSendTimeout = 30 * time.Second

// inBackground runs fn after the response, so its duration (a store
// write, an email) does not reveal whether an account exists. At most
// maxBackgroundSends run at once; beyond that the work is dropped and
// logged rather than queued without bound. fn gets a context that keeps
// r's values, ignores its cancellation and ends after
// backgroundSendTimeout. A panic in fn is logged, not propagated.
func (a *Auth) inBackground(r *http.Request, what string, fn func(ctx context.Context)) {
	select {
	case a.sendSlots <- struct{}{}:
	default:
		a.logger.WarnContext(r.Context(), "goauth: too many emails in flight, request dropped", "flow", what)
		return
	}
	a.background.start()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), backgroundSendTimeout)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				a.logger.ErrorContext(ctx, "goauth: panic in background send", "flow", what, "panic", fmt.Sprint(p))
			}
			cancel()
			<-a.sendSlots
			a.background.done()
		}()
		fn(ctx)
	}()
}

// Flush waits until the emails being sent in the background are done, or
// ctx ends. Call it during graceful shutdown, after the HTTP server has
// stopped accepting requests. It is safe to call while requests are still
// served; sends started after the wait began may not be waited for.
func (a *Auth) Flush(ctx context.Context) error {
	select {
	case <-a.background.idle():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// backgroundWork counts running background sends. Unlike sync.WaitGroup,
// starting work while someone waits is allowed.
type backgroundWork struct {
	mu      sync.Mutex
	running int
	idleCh  chan struct{} // closed when running drops to zero
}

func (b *backgroundWork) start() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running == 0 {
		b.idleCh = make(chan struct{})
	}
	b.running++
}

func (b *backgroundWork) done() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.running--
	if b.running == 0 {
		close(b.idleCh)
	}
}

// idle returns a channel that is closed once no work is running.
func (b *backgroundWork) idle() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running == 0 {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return b.idleCh
}
