package goauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

// --- New: strategy configuration ---

func TestNew_RejectsInvalidStrategyConfig(t *testing.T) {
	key, _ := keys(t)
	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // weak on purpose: New must reject it
	if err != nil {
		t.Fatal(err)
	}
	jwtCfg := func(m func(*goauth.Config)) goauth.Config {
		c := goauth.Config{Strategy: goauth.StrategyJWT, Users: memory.NewUserStore(),
			RefreshTokens: memory.NewRefreshTokenStore(),
			Password:      goauth.PasswordConfig{BcryptCost: testCost},
			JWT:           goauth.JWTConfig{SigningKey: key, Issuer: testIssuer, Audience: testAudience}}
		m(&c)
		return c
	}
	cookieCfg := func(m func(*goauth.Config)) goauth.Config {
		c := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
		m(&c)
		return c
	}
	cases := map[string]goauth.Config{
		"no strategy":                  {Users: memory.NewUserStore()},
		"unknown strategy":             cookieCfg(func(c *goauth.Config) { c.Strategy = 99 }),
		"cookie without session store": cookieCfg(func(c *goauth.Config) { c.Sessions = nil }),
		"negative session TTL":         cookieCfg(func(c *goauth.Config) { c.Cookie.TTL = -time.Second }),
		"negative idle timeout":        cookieCfg(func(c *goauth.Config) { c.Cookie.IdleTimeout = -time.Second }),
		"SameSite=None without Secure": cookieCfg(func(c *goauth.Config) {
			c.Cookie.SameSite, c.Cookie.Insecure = http.SameSiteNoneMode, true
		}),
		"cookie name with a space":   cookieCfg(func(c *goauth.Config) { c.Cookie.Name = "my session" }),
		"cookie path with semicolon": cookieCfg(func(c *goauth.Config) { c.Cookie.Path = "/a;b" }),
		"jwt verification key without modulus": jwtCfg(func(c *goauth.Config) {
			c.JWT.VerificationKeys = []*rsa.PublicKey{{}}
		}),
		"invalid trusted origin":  cookieCfg(func(c *goauth.Config) { c.TrustedOrigins = []string{"not a url"} }),
		"jwt without signing key": jwtCfg(func(c *goauth.Config) { c.JWT.SigningKey = nil }),
		"jwt with 1024-bit key":   jwtCfg(func(c *goauth.Config) { c.JWT.SigningKey = weak }),
		"jwt with weak verification key": jwtCfg(func(c *goauth.Config) {
			c.JWT.VerificationKeys = []*rsa.PublicKey{&weak.PublicKey}
		}),
		"jwt without issuer":        jwtCfg(func(c *goauth.Config) { c.JWT.Issuer = "" }),
		"jwt without audience":      jwtCfg(func(c *goauth.Config) { c.JWT.Audience = "" }),
		"jwt without refresh store": jwtCfg(func(c *goauth.Config) { c.RefreshTokens = nil }),
		"jwt negative access TTL":   jwtCfg(func(c *goauth.Config) { c.JWT.AccessTTL = -time.Second }),
		"jwt negative refresh TTL":  jwtCfg(func(c *goauth.Config) { c.JWT.RefreshTTL = -time.Second }),
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// --- Handler: input validation (shared by both strategies) ---

func TestHandler_RegisterValidation(t *testing.T) {
	// More registrations than the default limit; limits are tested apart.
	e := newEnv(t, goauth.StrategyCookie, withLimits(goauth.RateLimits{RegisterPerIP: limitsOff}))

	got := e.register(t, "  Ada@Example.com")
	if got["email"] != "ada@example.com" || got["user_id"] == "" {
		t.Fatalf("register body = %v", got)
	}

	cases := []struct {
		name, email, password string
		status                int
		code                  string
	}{
		{"duplicate email", "ada@example.com", "another one", http.StatusConflict, "email_taken"},
		{"invalid email", "nope", "correct horse", http.StatusBadRequest, "invalid_email"},
		{"short password", "b@example.com", "short", http.StatusBadRequest, "password_too_short"},
		{"long password", "c@example.com", strings.Repeat("a", 73), http.StatusBadRequest, "password_too_long"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := e.do(t, "POST", "/auth/register", map[string]string{"email": c.email, "password": c.password})
			wantError(t, w, c.status, c.code)
		})
	}
}

func TestHandler_RejectsMalformedRequests(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)

	w := e.do(t, "POST", "/auth/login", nil, withHeader("Content-Type", "text/plain"))
	wantError(t, w, http.StatusUnsupportedMediaType, "unsupported_media_type")

	w = e.do(t, "POST", "/auth/login", "not an object")
	wantError(t, w, http.StatusBadRequest, "invalid_request")

	big := map[string]string{"email": "a@example.com", "password": strings.Repeat("a", 70<<10)}
	w = e.do(t, "POST", "/auth/login", big)
	wantError(t, w, http.StatusRequestEntityTooLarge, "request_too_large")

	w = e.do(t, "GET", "/auth/login", nil)
	wantStatus(t, w, http.StatusMethodNotAllowed)
}

// --- Cookie strategy ---

func TestCookie_LoginSetsSecureSessionCookie(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	reg := e.register(t, "ada@example.com")

	w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": "correct horse"})
	wantStatus(t, w, http.StatusOK)
	if body := decode(t, w); body["user_id"] != reg["user_id"] || body["email"] != "ada@example.com" {
		t.Fatalf("login body = %v", body)
	}
	c := sessionCookie(t, w)
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatalf("cookie flags: HttpOnly=%v Secure=%v SameSite=%v Path=%q", c.HttpOnly, c.Secure, c.SameSite, c.Path)
	}
	if c.MaxAge != int(goauth.DefaultSessionTTL.Seconds()) {
		t.Fatalf("MaxAge = %d, want %d", c.MaxAge, int(goauth.DefaultSessionTTL.Seconds()))
	}
	if len(c.Value) < 43 { // 256 bits in base64url
		t.Fatalf("session ID %q is shorter than 256 bits", c.Value)
	}
	if _, err := e.sessions.Get(context.Background(), c.Value); !errors.Is(err, goauth.ErrTokenNotFound) {
		t.Fatalf("raw session ID must not be stored, Get(raw) = %v", err)
	}
}

func TestCookie_WrongPasswordSetsNoCookie(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")

	w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": "wrong horse"})
	wantError(t, w, http.StatusUnauthorized, "invalid_credentials")
	if len(w.Result().Cookies()) != 0 {
		t.Fatalf("failed login set cookies: %v", w.Result().Cookies())
	}
}

func TestCookie_AuthenticateAndMe(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	reg := e.register(t, "ada@example.com")
	c := e.loginCookie(t, "ada@example.com")

	for _, path := range []string{"/auth/me", "/app"} {
		w := e.do(t, "GET", path, nil, withCookie(c))
		wantStatus(t, w, http.StatusOK)
		if body := decode(t, w); body["user_id"] != reg["user_id"] || body["email"] != "ada@example.com" {
			t.Fatalf("%s body = %v", path, body)
		}
	}

	wantError(t, e.do(t, "GET", "/app", nil), http.StatusUnauthorized, "unauthenticated")
	bogus := &http.Cookie{Name: goauth.DefaultCookieName, Value: "forged"} //nolint:gosec // client-side forged cookie
	wantError(t, e.do(t, "GET", "/app", nil, withCookie(bogus)), http.StatusUnauthorized, "unauthenticated")
}

func TestCookie_LogoutInvalidatesSession(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	c := e.loginCookie(t, "ada@example.com")

	w := e.do(t, "POST", "/auth/logout", nil, withCookie(c))
	wantStatus(t, w, http.StatusNoContent)
	if cleared := sessionCookie(t, w); cleared.MaxAge >= 0 {
		t.Fatalf("logout must expire the cookie, MaxAge = %d", cleared.MaxAge)
	}
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusUnauthorized)
}

func TestCookie_LogoutAllInvalidatesEverySession(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	e.register(t, "bob@example.com")
	laptop := e.loginCookie(t, "ada@example.com")
	phone := e.loginCookie(t, "ada@example.com")
	bob := e.loginCookie(t, "bob@example.com")

	w := e.do(t, "POST", "/auth/logout-all", nil, withCookie(laptop))
	wantStatus(t, w, http.StatusNoContent)
	if c := sessionCookie(t, w); c.Value != "" || c.MaxAge >= 0 {
		t.Fatalf("cookie not cleared: %+v", c)
	}

	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(laptop)), http.StatusUnauthorized)
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(phone)), http.StatusUnauthorized)
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(bob)), http.StatusOK)
	wantStatus(t, e.do(t, "POST", "/auth/logout-all", nil), http.StatusUnauthorized)
}

func TestCookie_LoginReplacesExistingSession(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	old := e.loginCookie(t, "ada@example.com")

	w := e.do(t, "POST", "/auth/login",
		map[string]string{"email": "ada@example.com", "password": "correct horse"}, withCookie(old))
	wantStatus(t, w, http.StatusOK)
	if sessionCookie(t, w).Value == old.Value {
		t.Fatal("login must issue a new session ID")
	}
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(old)), http.StatusUnauthorized)
}

func TestCookie_AbsoluteExpiry(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Cookie.TTL = time.Hour })
	e.register(t, "ada@example.com")
	c := e.loginCookie(t, "ada@example.com")

	e.clock.Advance(59 * time.Minute)
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusOK)
	e.clock.Advance(time.Minute)
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusUnauthorized)
}

func TestCookie_IdleTimeout(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Cookie.IdleTimeout = 30 * time.Minute })
	e.register(t, "ada@example.com")
	c := e.loginCookie(t, "ada@example.com")

	// Activity keeps the session alive past the idle timeout in total.
	for range 3 {
		e.clock.Advance(20 * time.Minute)
		wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusOK)
	}
	e.clock.Advance(30 * time.Minute)
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusUnauthorized)
}

// disablingStore lets a test disable a user after login.
type disablingStore struct {
	*memory.UserStore
	disabled map[string]bool
}

func (s disablingStore) GetByID(ctx context.Context, id string) (goauth.User, error) {
	u, err := s.UserStore.GetByID(ctx, id)
	if err == nil && s.disabled[id] {
		u.DisabledAt = time.Now()
	}
	return u, err
}

func (s disablingStore) GetByEmail(ctx context.Context, email string) (goauth.User, error) {
	u, err := s.UserStore.GetByEmail(ctx, email)
	if err == nil && s.disabled[u.ID] {
		u.DisabledAt = time.Now()
	}
	return u, err
}

func TestCookie_DisabledUserLosesSession(t *testing.T) {
	store := disablingStore{UserStore: memory.NewUserStore(), disabled: map[string]bool{}}
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Users = store })
	reg := e.register(t, "ada@example.com")
	c := e.loginCookie(t, "ada@example.com")

	store.disabled[reg["user_id"].(string)] = true
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusUnauthorized)
}

func TestCookie_CSRF(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
	})
	e.register(t, "ada@example.com")
	c := e.loginCookie(t, "ada@example.com")
	crossSite := withHeader("Sec-Fetch-Site", "cross-site")

	denied := e.do(t, "POST", "/auth/logout-all", nil, withCookie(c), crossSite)
	wantError(t, denied, http.StatusForbidden, "cross_origin_request")
	if cc := denied.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("CSRF rejection Cache-Control = %q, want no-store", cc)
	}
	wantStatus(t, e.do(t, "POST", "/app", nil, withCookie(c), crossSite), http.StatusForbidden)
	wantStatus(t, e.do(t, "POST", "/auth/login",
		map[string]string{"email": "ada@example.com", "password": "correct horse"}, crossSite), http.StatusForbidden)

	// Safe methods and trusted origins are allowed.
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c), crossSite), http.StatusOK)
	wantStatus(t, e.do(t, "POST", "/app", nil, withCookie(c), crossSite,
		withHeader("Origin", "https://app.example.com")), http.StatusOK)
}

func TestCookie_RefreshIsNotAvailable(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	wantStatus(t, e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": "x"}), http.StatusNotFound)
}

func TestCookie_IdleTimeoutShorterThanTouchInterval(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Cookie.IdleTimeout = 30 * time.Second })
	e.register(t, "ada@example.com")
	c := e.loginCookie(t, "ada@example.com")

	for range 4 { // active every 20s: must stay logged in
		e.clock.Advance(20 * time.Second)
		wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusOK)
	}
	e.clock.Advance(30 * time.Second)
	wantStatus(t, e.do(t, "GET", "/app", nil, withCookie(c)), http.StatusUnauthorized)
}

func TestCookie_UserAgentIsTruncatedToValidUTF8(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	e.register(t, "ada@example.com")
	ua := strings.Repeat("a", 511) + "ñ" // the 2-byte rune straddles the 512-byte limit
	w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ada@example.com", "password": testPassword},
		withHeader("User-Agent", ua))
	wantStatus(t, w, http.StatusOK)

	// SR-2: sessions are stored under the SHA-256 of the cookie value.
	sum := sha256.Sum256([]byte(sessionCookie(t, w).Value))
	s, err := e.sessions.Get(context.Background(), hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatalf("Get session: %v", err)
	}
	if !utf8.ValidString(s.UserAgent) || len(s.UserAgent) > 512 {
		t.Fatalf("stored User-Agent invalid or too long (%d bytes)", len(s.UserAgent))
	}
}

func TestNew_DefaultClockIsUTC(t *testing.T) {
	users := memory.NewUserStore()
	a, err := goauth.New(cookieConfig(users, memory.NewSessionStore()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	id, err := a.Register(context.Background(), "ada@example.com", testPassword)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	u, _ := users.GetByID(context.Background(), id.UserID)
	if u.CreatedAt.Location() != time.UTC {
		t.Fatalf("CreatedAt location = %v, want UTC", u.CreatedAt.Location())
	}
}
