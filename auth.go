// Package goauth is a reusable authentication module for Go backends.
//
// It provides managed-mode registration and login by email and password,
// cookie sessions or RS256 JWT access + refresh tokens (one strategy per
// Auth), an Authenticate middleware and net/http handlers, all on top of
// pluggable stores.
package goauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// DefaultMinPasswordLength is used when Config.Password.MinLength is zero.
const DefaultMinPasswordLength = 8

const maxEmailLength = 254

// Config configures an Auth. Strategy, Users and the stores and keys of
// the chosen strategy are required; every other field has a
// production-safe default.
type Config struct {
	// Strategy is StrategyCookie or StrategyJWT. Required.
	Strategy Strategy
	// Users stores accounts in managed mode. Required.
	Users UserStore
	// Sessions stores cookie sessions. Required for StrategyCookie.
	Sessions SessionStore
	// RefreshTokens stores refresh tokens. Required for StrategyJWT.
	RefreshTokens RefreshTokenStore
	// Roles stores which roles each user holds. Required when
	// RolePermissions is set, and only then.
	Roles RoleStore
	// RolePermissions maps each role to the permissions it grants, for
	// example {"admin": {"reports:read", "users:manage"}}. It lives in code
	// so that changing what a role can do goes through code review. Nil
	// turns RBAC off: no role can be assigned, Can always returns false and
	// every Require* panics when it is built, since no role is declared.
	RolePermissions map[string][]string
	// PasswordReset enables POST /password/forgot and /password/reset.
	// Off while its URL is empty. Needs Mailer and OneTimeTokens.
	PasswordReset EmailLinkConfig
	// MagicLink enables passwordless login with POST /magic-link and
	// /magic-link/verify. Off while its URL is empty. Needs Mailer and
	// OneTimeTokens.
	MagicLink EmailLinkConfig
	// OAuth enables sign-in with OAuth providers. Off while it has no
	// providers. Needs OAuthIdentities and OneTimeTokens.
	OAuth OAuthConfig
	// OAuthIdentities stores which provider accounts belong to which user.
	OAuthIdentities OAuthIdentityStore
	// Passkeys enables WebAuthn passkeys. Off while it has no Ceremony.
	// Needs PasskeyStore and OneTimeTokens.
	Passkeys PasskeyConfig
	// PasskeyStore stores registered passkeys. When set, a password reset
	// removes the user's passkeys, even with Passkeys off.
	PasskeyStore PasskeyStore
	// Mailer sends password-reset and magic-link emails.
	Mailer Mailer
	// OneTimeTokens stores password-reset and magic-link tokens, OAuth
	// state, link tickets and exchange codes, and passkey ceremony state.
	OneTimeTokens OneTimeTokenStore
	// Cookie configures StrategyCookie.
	Cookie CookieConfig
	// JWT configures StrategyJWT.
	JWT JWTConfig
	// RateLimiter counts requests for RateLimits. Nil means
	// NewMemoryRateLimiter, whose limits are per process; with several
	// instances, use a shared limiter such as the Redis one.
	RateLimiter RateLimiter
	// RateLimits sets per-endpoint limits. Zero fields use the defaults.
	RateLimits RateLimits
	// TrustedProxies are the reverse proxies or load balancers in front of
	// the service, as CIDR prefixes ("10.0.0.0/8") or addresses. Only
	// requests from them have their X-Forwarded-For header read to find
	// the client IP, which rate limits and audit events use. Empty means
	// the client IP is always the TCP peer. List only the proxies: every
	// address in a listed range is trusted to write X-Forwarded-For, so a
	// client inside one (for example a broad "10.0.0.0/8" that also covers
	// internal clients) can choose the IP goauth sees.
	TrustedProxies []string
	// TrustedOrigins are extra origins ("https://app.example.com") allowed
	// to send cross-origin state-changing requests under StrategyCookie.
	TrustedOrigins []string
	// Audit receives security events. Nil means NewSlogAuditSink(Logger).
	Audit AuditSink
	// RequestID returns the request ID recorded in audit events. Nil reads
	// the X-Request-ID header, keeping up to 128 printable ASCII bytes.
	RequestID func(*http.Request) string
	// Logger receives internal errors (never secrets). Nil means slog.Default().
	Logger *slog.Logger
	// Now returns the current time. Nil means time.Now in UTC. Useful in tests.
	Now func() time.Time
	// Hasher overrides the default bcrypt hasher. When set,
	// Password.BcryptCost must be zero.
	Hasher PasswordHasher
	// Password configures hashing and the password policy.
	Password PasswordConfig
}

// PasswordConfig configures password hashing and policy.
type PasswordConfig struct {
	// Disabled turns passwords off: POST /register, /login,
	// /password/forgot and /password/reset do not exist, their Go functions
	// return ErrNotEnabled and Config.PasswordReset is ignored. Needs OAuth
	// or MagicLink, or nobody could sign in for the first time. Stored
	// hashes are kept, and work again if passwords are turned back on.
	Disabled bool
	// BcryptCost of the default hasher. Zero means DefaultBcryptCost.
	BcryptCost int
	// MinLength in characters. Zero means DefaultMinPasswordLength.
	// With the default bcrypt hasher it cannot exceed 72.
	MinLength int
	// Check is an optional extra policy, for example a breach check.
	// A non-nil error rejects the password with ErrPasswordRejected.
	Check func(ctx context.Context, password string) error
}

// Auth is the entry point of the module. It is safe for concurrent use.
type Auth struct {
	users UserStore
	// passwordOff is Config.Password.Disabled.
	passwordOff bool
	hasher      PasswordHasher
	minLength   int
	check       func(ctx context.Context, password string) error
	// dummyHash is compared against when the email is unknown, so failed
	// logins take the same time whether or not the account exists.
	dummyHash string
	now       func() time.Time
	logger    *slog.Logger

	roles RoleStore
	// rolePerms is a copy of Config.RolePermissions as sets.
	rolePerms map[string]map[string]struct{}

	proxies trustedProxies
	// warnForwardedFor logs once that X-Forwarded-For is being ignored.
	warnForwardedFor sync.Once
	warnLimiterFull  sync.Once
	auditSink        AuditSink
	requestID        func(*http.Request) string
	limiter          RateLimiter
	limits           RateLimits

	reset        *emailLink // nil when password reset is off
	magic        *emailLink // nil when magic links are off
	mailer       Mailer
	oneTime      OneTimeTokenStore
	oauth        *oauthSetup // nil when OAuth is off
	identities   OAuthIdentityStore
	ceremony     PasskeyCeremony // nil when passkeys are off
	passkeyStore PasskeyStore
	sendSlots    chan struct{}
	background   backgroundWork

	strategy Strategy
	sessions SessionStore                // StrategyCookie
	cookie   CookieConfig                // StrategyCookie, defaults resolved
	csrf     *http.CrossOriginProtection // StrategyCookie
	tokens   RefreshTokenStore           // StrategyJWT
	jwt      *jwtKeys                    // StrategyJWT
}

// New validates cfg and returns an Auth. It returns an error wrapping
// ErrInvalidConfig if cfg is incomplete or unsafe.
func New(cfg Config) (*Auth, error) {
	if cfg.Users == nil {
		return nil, fmt.Errorf("%w: Users store is required", ErrInvalidConfig)
	}

	minLength := cfg.Password.MinLength
	switch {
	case minLength == 0:
		minLength = DefaultMinPasswordLength
	case minLength < 0:
		return nil, fmt.Errorf("%w: Password.MinLength %d is negative", ErrInvalidConfig, minLength)
	case cfg.Hasher == nil && minLength > maxPasswordBytes:
		// The default bcrypt hasher cannot accept more than 72 bytes, so a
		// higher minimum would reject every password.
		return nil, fmt.Errorf("%w: Password.MinLength %d exceeds bcrypt's %d-byte limit",
			ErrInvalidConfig, minLength, maxPasswordBytes)
	}

	hasher := cfg.Hasher
	if hasher != nil && cfg.Password.BcryptCost != 0 {
		return nil, fmt.Errorf("%w: set either Hasher or Password.BcryptCost, not both", ErrInvalidConfig)
	}
	if hasher == nil {
		cost := cfg.Password.BcryptCost
		if cost == 0 {
			cost = DefaultBcryptCost
		}
		var err error
		if hasher, err = NewBcryptHasher(cost); err != nil {
			return nil, err
		}
	}

	a := &Auth{
		users:       cfg.Users,
		passwordOff: cfg.Password.Disabled,
		hasher:      hasher,
		minLength:   minLength,
		check:       cfg.Password.Check,
		now:         cfg.Now,
		logger:      cfg.Logger,
		strategy:    cfg.Strategy,
	}
	if a.now == nil {
		a.now = func() time.Time { return time.Now().UTC() }
	}
	if a.logger == nil {
		a.logger = slog.Default()
	}
	a.auditSink, a.requestID = cfg.Audit, cfg.RequestID
	if a.auditSink == nil {
		a.auditSink = NewSlogAuditSink(a.logger)
	}
	if a.requestID == nil {
		a.requestID = headerRequestID
	}
	proxies, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	a.proxies = proxies
	if a.limits, err = resolveRateLimits(cfg.RateLimits); err != nil {
		return nil, err
	}
	a.limiter = cfg.RateLimiter
	if a.limiter == nil {
		a.limiter = newMemoryRateLimiter(a.now)
	}
	if err := a.configureRBAC(cfg); err != nil {
		return nil, err
	}
	if err := a.configureEmailLinks(cfg); err != nil {
		return nil, err
	}
	if err := a.configureOAuth(cfg); err != nil {
		return nil, err
	}
	if a.passwordOff && a.magic == nil && a.oauth == nil {
		// Passkeys do not count: only a signed-in user can add one.
		return nil, fmt.Errorf("%w: Password.Disabled needs OAuth or MagicLink, or nobody could sign in for the first time", ErrInvalidConfig)
	}
	if err := a.configurePasskeys(cfg); err != nil {
		return nil, err
	}
	if err := a.configureStrategy(cfg); err != nil {
		return nil, err
	}

	// Computed last: it costs a full hash, so invalid configs fail fast.
	dummyHash, err := hasher.Hash(context.Background(), rand.Text())
	if err != nil {
		return nil, fmt.Errorf("goauth: create dummy hash: %w", err)
	}
	a.dummyHash = dummyHash
	return a, nil
}

func (a *Auth) configureStrategy(cfg Config) error {
	switch cfg.Strategy {
	case StrategyCookie:
		if cfg.Sessions == nil {
			return fmt.Errorf("%w: Sessions store is required for StrategyCookie", ErrInvalidConfig)
		}
		cookie, err := resolveCookie(cfg.Cookie)
		if err != nil {
			return err
		}
		csrf := http.NewCrossOriginProtection()
		for _, origin := range cfg.TrustedOrigins {
			if err := csrf.AddTrustedOrigin(origin); err != nil {
				return fmt.Errorf("%w: trusted origin %q: %w", ErrInvalidConfig, origin, err)
			}
		}
		csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			writeError(w, http.StatusForbidden, "cross_origin_request")
		}))
		a.sessions, a.cookie, a.csrf = cfg.Sessions, cookie, csrf
	case StrategyJWT:
		if cfg.RefreshTokens == nil {
			return fmt.Errorf("%w: RefreshTokens store is required for StrategyJWT", ErrInvalidConfig)
		}
		keys, err := newJWTKeys(cfg.JWT)
		if err != nil {
			return err
		}
		a.tokens, a.jwt = cfg.RefreshTokens, keys
	default:
		return fmt.Errorf("%w: Strategy must be StrategyCookie or StrategyJWT", ErrInvalidConfig)
	}
	return nil
}

// Register creates a managed-mode account. It returns ErrInvalidEmail,
// ErrPasswordTooShort, ErrPasswordTooLong (from the hasher),
// ErrPasswordRejected or ErrEmailTaken for invalid input, and ErrNotEnabled
// when Config.Password.Disabled is set.
func (a *Auth) Register(ctx context.Context, email, password string) (Identity, error) {
	if a.passwordOff {
		return Identity{}, ErrNotEnabled
	}
	password = normalizePassword(password)
	email, err := normalizeEmail(email)
	if err != nil {
		return Identity{}, err
	}
	if err := a.validatePassword(ctx, password); err != nil {
		return Identity{}, err
	}

	hash, err := a.hasher.Hash(ctx, password)
	if err != nil {
		return Identity{}, fmt.Errorf("goauth: hash password: %w", err)
	}
	return a.createUser(ctx, email, hash)
}

// createUser stores a new account. email is already normalized; an empty
// hash means no password.
func (a *Auth) createUser(ctx context.Context, email, hash string) (Identity, error) {
	now := a.now()
	u := User{ID: rand.Text(), Email: email, PasswordHash: hash, CreatedAt: now, UpdatedAt: now}
	if err := a.users.Create(ctx, u); err != nil {
		if errors.Is(err, ErrEmailTaken) {
			return Identity{}, ErrEmailTaken
		}
		return Identity{}, fmt.Errorf("goauth: create user: %w", err)
	}
	return Identity{UserID: u.ID, Email: u.Email}, nil
}

// CreateUser creates an account without a password from an email address,
// for example when an invitation is accepted. It returns ErrInvalidEmail or
// ErrEmailTaken for invalid input. It sends no email and records no audit
// event: follow it with RequestMagicLink to let the user in.
//
// No endpoint calls it, so the application decides who may. ErrEmailTaken
// reveals that an account exists: do not pass it on to anonymous clients.
func (a *Auth) CreateUser(ctx context.Context, email string) (Identity, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return Identity{}, err
	}
	return a.createUser(ctx, email, "")
}

// Login verifies an email and password. Every credential failure (unknown
// email, wrong password, disabled account, malformed input) returns
// exactly ErrInvalidCredentials. An unusable stored hash (for example an
// account without a password) counts as a credential failure. Other errors
// come from the store. It returns ErrNotEnabled when
// Config.Password.Disabled is set.
//
// When the stored hash uses outdated parameters it is replaced
// transparently; a failure to store the new hash does not fail the login.
func (a *Auth) Login(ctx context.Context, email, password string) (Identity, error) {
	if a.passwordOff {
		return Identity{}, ErrNotEnabled
	}
	id, _, err := a.login(ctx, email, password)
	return id, err
}

// login is Login that also returns the ID of the account a credential
// failure was about, when it exists, for the audit log.
func (a *Auth) login(ctx context.Context, email, password string) (Identity, string, error) {
	password = normalizePassword(password)
	email, err := normalizeEmail(email)
	if err != nil {
		a.compareDummy(ctx, password)
		return Identity{}, "", ErrInvalidCredentials
	}

	u, err := a.users.GetByEmail(ctx, email)
	if errors.Is(err, ErrUserNotFound) {
		a.compareDummy(ctx, password)
		return Identity{}, "", ErrInvalidCredentials
	}
	if err != nil {
		return Identity{}, "", fmt.Errorf("goauth: load user: %w", err)
	}

	if u.PasswordHash == "" {
		// An account created through OAuth has no password (yet).
		a.compareDummy(ctx, password)
		return Identity{}, u.ID, ErrInvalidCredentials
	}
	ok, err := a.hasher.Verify(ctx, u.PasswordHash, password)
	if err != nil {
		// The hash is empty or corrupted. Fail closed with the generic error
		// so the response does not reveal that the account exists, and pay
		// for a comparison so the timing does not either.
		a.logger.WarnContext(ctx, "goauth: unusable password hash", "user_id", u.ID, "err", err)
		a.compareDummy(ctx, password)
		return Identity{}, u.ID, ErrInvalidCredentials
	}
	if !ok || u.Disabled() {
		return Identity{}, u.ID, ErrInvalidCredentials
	}

	if a.hasher.NeedsRehash(u.PasswordHash) {
		// Best effort: the credentials are already verified, and failing
		// the login because the upgrade could not be stored would turn a
		// storage hiccup into an outage. The upgrade is retried on the next
		// login. The store only writes if the hash is still the one
		// verified here, so a concurrent password change is never overwritten.
		a.rehash(ctx, u, password)
	}
	return Identity{UserID: u.ID, Email: u.Email}, u.ID, nil
}

func (a *Auth) rehash(ctx context.Context, u User, password string) {
	hash, err := a.hasher.Hash(ctx, password)
	if err == nil {
		err = a.users.UpdatePasswordHash(ctx, u.ID, u.PasswordHash, hash, a.now())
	}
	if err != nil && !errors.Is(err, ErrPasswordHashChanged) {
		a.logger.WarnContext(ctx, "goauth: rehash password", "user_id", u.ID, "err", err)
	}
}

func (a *Auth) compareDummy(ctx context.Context, password string) {
	_, _ = a.hasher.Verify(ctx, a.dummyHash, password)
}

func (a *Auth) validatePassword(ctx context.Context, password string) error {
	if utf8.RuneCountInString(password) < a.minLength {
		return ErrPasswordTooShort
	}
	if a.check != nil {
		if err := a.check(ctx, password); err != nil {
			return fmt.Errorf("%w: %w", ErrPasswordRejected, err)
		}
	}
	return nil
}

// normalizePassword applies Unicode NFKC so the same visible password
// typed on different systems (for example a precomposed "ñ" versus "n" plus
// a combining tilde) produces the same bytes. Length checks and hashing run
// on the normalized form. Changing this invalidates every stored hash.
func normalizePassword(password string) string {
	return norm.NFKC.String(password)
}

// normalizeEmail trims and lower-cases email and accepts only a bare
// address ("ada@example.com", not "Ada <ada@example.com>").
func normalizeEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > maxEmailLength {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return "", ErrInvalidEmail
	}
	return email, nil
}
