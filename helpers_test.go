package goauth_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

// testRolePermissions is the role → permissions map of the test envs.
func testRolePermissions() map[string][]string {
	return map[string][]string{
		"admin":  {"reports:read", "reports:write", "users:manage"},
		"editor": {"reports:read", "reports:write"},
		"viewer": {"reports:read"},
	}
}

const (
	testPassword = "correct horse"
	testIssuer   = "https://auth.example.com"
	testAudience = "example-api"
)

// RSA key generation is slow, so the test keys are created once.
var (
	keysOnce          sync.Once
	testKey, otherKey *rsa.PrivateKey
)

func keys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		if testKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if otherKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return testKey, otherKey
}

// fakeClock is a manually advanced clock for expiry tests.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *fakeClock { return &fakeClock{now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// env is a running goauth instance mounted the way the README shows.
type env struct {
	auth     *goauth.Auth
	users    *memory.UserStore
	sessions *memory.SessionStore
	tokens   *memory.RefreshTokenStore
	roles    *memory.RoleStore
	clock    *fakeClock
	mux      *http.ServeMux
}

func cookieConfig(users goauth.UserStore, sessions goauth.SessionStore) goauth.Config {
	return goauth.Config{
		Strategy: goauth.StrategyCookie,
		Users:    users,
		Sessions: sessions,
		Password: goauth.PasswordConfig{BcryptCost: testCost},
	}
}

func newEnv(t *testing.T, strategy goauth.Strategy, mutate ...func(*goauth.Config)) *env {
	t.Helper()
	key, _ := keys(t)
	e := &env{
		users:    memory.NewUserStore(),
		sessions: memory.NewSessionStore(),
		tokens:   memory.NewRefreshTokenStore(),
		roles:    memory.NewRoleStore(),
		clock:    newClock(),
	}
	cfg := goauth.Config{
		Strategy:        strategy,
		Users:           e.users,
		Sessions:        e.sessions,
		RefreshTokens:   e.tokens,
		Roles:           e.roles,
		RolePermissions: testRolePermissions(),
		Password:        goauth.PasswordConfig{BcryptCost: testCost},
		Now:             e.clock.Now,
	}
	if strategy == goauth.StrategyJWT {
		cfg.Sessions = nil
		cfg.JWT = goauth.JWTConfig{SigningKey: key, Issuer: testIssuer, Audience: testAudience}
	} else {
		cfg.RefreshTokens = nil
	}
	for _, m := range mutate {
		m(&cfg)
	}
	a, err := goauth.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.auth = a
	e.mux = http.NewServeMux()
	e.mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	e.mux.Handle("GET /.well-known/jwks.json", a.JWKSHandler())
	e.mux.Handle("/app", a.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := goauth.FromContext(r.Context())
		if !ok {
			http.Error(w, "no identity in context", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"user_id": id.UserID, "email": id.Email})
	})))
	return e
}

type reqOpt func(*http.Request)

func withCookie(c *http.Cookie) reqOpt { return func(r *http.Request) { r.AddCookie(c) } }
func withBearer(tok string) reqOpt {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}
func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

// do sends a request. A non-nil body is encoded as JSON.
func (e *env) do(t *testing.T, method, path string, body any, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequestWithContext(context.Background(), method, path, &buf)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	return w
}

func decode(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return m
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, code int) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("status = %d, want %d; body %s", w.Code, code, w.Body.String())
	}
}

func wantError(t *testing.T, w *httptest.ResponseRecorder, code int, errCode string) {
	t.Helper()
	wantStatus(t, w, code)
	if got := decode(t, w)["error"]; got != errCode {
		t.Fatalf("error = %v, want %q", got, errCode)
	}
}

func (e *env) register(t *testing.T, email string) map[string]any {
	t.Helper()
	w := e.do(t, "POST", "/auth/register", map[string]string{"email": email, "password": testPassword})
	wantStatus(t, w, http.StatusCreated)
	return decode(t, w)
}

func sessionCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == goauth.DefaultCookieName {
			return c
		}
	}
	t.Fatalf("no %s cookie in response", goauth.DefaultCookieName)
	return nil
}

// loginCookie logs in, returning the session cookie.
func (e *env) loginCookie(t *testing.T, email string) *http.Cookie {
	t.Helper()
	w := e.do(t, "POST", "/auth/login", map[string]string{"email": email, "password": testPassword})
	wantStatus(t, w, http.StatusOK)
	return sessionCookie(t, w)
}

// loginJWT logs in and returns the access and refresh tokens.
func (e *env) loginJWT(t *testing.T, email string) (access, refresh string) {
	t.Helper()
	w := e.do(t, "POST", "/auth/login", map[string]string{"email": email, "password": testPassword})
	wantStatus(t, w, http.StatusOK)
	m := decode(t, w)
	return m["access_token"].(string), m["refresh_token"].(string)
}
