package gin_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	goauth "github.com/davicafu/go-auth-kit"
	goauthgin "github.com/davicafu/go-auth-kit/adapters/gin"
	"github.com/davicafu/go-auth-kit/store/memory"
)

const password = "correct horse battery"

func init() { gin.SetMode(gin.TestMode) }

// app is a gin engine protected by goauth. reached records which
// handlers ran, to prove a refused request stops the chain.
type app struct {
	auth    *goauth.Auth
	engine  *gin.Engine
	reached []string
}

func newApp(t *testing.T, strategy goauth.Strategy) *app {
	t.Helper()
	cfg := goauth.Config{
		Strategy:        strategy,
		Users:           memory.NewUserStore(),
		Roles:           memory.NewRoleStore(),
		RolePermissions: map[string][]string{"admin": {"reports:read"}, "member": {}},
		Password:        goauth.PasswordConfig{BcryptCost: 4},
	}
	if strategy == goauth.StrategyJWT {
		cfg.RefreshTokens = memory.NewRefreshTokenStore()
		cfg.JWT = goauth.JWTConfig{SigningKey: signingKey(t), Issuer: "https://auth.example.com", Audience: "api"}
	} else {
		cfg.Sessions = memory.NewSessionStore()
	}
	a, err := goauth.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	x := &app{auth: a, engine: gin.New()}
	x.engine.Any("/auth/*path", gin.WrapH(http.StripPrefix("/auth", a.Handler())))
	mark := func(name string) gin.HandlerFunc {
		return func(c *gin.Context) {
			x.reached = append(x.reached, name)
			c.Next()
		}
	}
	whoami := func(c *gin.Context) {
		x.reached = append(x.reached, "handler")
		id, ok := goauth.FromContext(c.Request.Context())
		if !ok {
			c.String(http.StatusInternalServerError, "no identity")
			return
		}
		c.JSON(http.StatusOK, gin.H{"user_id": id.UserID, "email": id.Email})
	}
	api := x.engine.Group("/api", goauthgin.Middleware(a.Authenticate), mark("after-auth"))
	api.GET("/me", whoami)
	api.POST("/me", whoami)
	api.GET("/reports", goauthgin.Middleware(a.RequirePermission("reports:read")), mark("after-perm"), whoami)
	api.GET("/admin", goauthgin.Middleware(a.RequireRole("admin")), mark("after-role"), whoami)
	return x
}

func (x *app) do(t *testing.T, method, path, body string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, "https://api.example.com"+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		r.Header[k] = v
	}
	w := httptest.NewRecorder()
	x.engine.ServeHTTP(w, r)
	return w
}

// signIn registers email through the mounted handler, logs in and
// returns the credential header and the user ID.
func (x *app) signIn(t *testing.T, strategy goauth.Strategy, email string) (http.Header, string) {
	t.Helper()
	creds := `{"email":"` + email + `","password":"` + password + `"}`
	w := x.do(t, "POST", "/auth/register", creds, nil)
	var reg map[string]any
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &reg) != nil {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	if strategy == goauth.StrategyJWT {
		return x.relogin(t, email), reg["user_id"].(string)
	}
	w = x.do(t, "POST", "/auth/login", creds, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	c := w.Result().Cookies()[0]
	return http.Header{"Cookie": {c.Name + "=" + c.Value}}, reg["user_id"].(string)
}

func (x *app) wantReached(t *testing.T, want ...string) {
	t.Helper()
	if strings.Join(x.reached, ",") != strings.Join(want, ",") {
		t.Fatalf("reached %v, want %v", x.reached, want)
	}
	x.reached = nil
}

var strategies = map[string]goauth.Strategy{"cookie": goauth.StrategyCookie, "jwt": goauth.StrategyJWT}

// S1/S4: the identity reaches gin handlers; a refused request stops the
// chain, so no later handler runs.
func TestMiddleware(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			x := newApp(t, strategy)

			w := x.do(t, "GET", "/api/me", "", nil)
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "unauthenticated") {
				t.Fatalf("anonymous: %d %s", w.Code, w.Body)
			}
			x.wantReached(t)

			cred, userID := x.signIn(t, strategy, "ada@example.com")
			w = x.do(t, "GET", "/api/me", "", cred)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), userID) || !strings.Contains(w.Body.String(), "ada@example.com") {
				t.Fatalf("signed in: %d %s", w.Code, w.Body)
			}
			x.wantReached(t, "after-auth", "handler")

			for _, path := range []string{"/api/admin", "/api/reports"} {
				if w := x.do(t, "GET", path, "", cred); w.Code != http.StatusForbidden {
					t.Fatalf("%s without role: %d %s", path, w.Code, w.Body)
				}
				x.wantReached(t, "after-auth")
			}

			if err := x.auth.AssignRole(context.Background(), userID, "admin"); err != nil {
				t.Fatal(err)
			}
			if strategy == goauth.StrategyJWT { // roles are signed in at login
				cred = x.relogin(t, "ada@example.com")
			}
			if w := x.do(t, "GET", "/api/admin", "", cred); w.Code != http.StatusOK {
				t.Fatalf("admin: %d %s", w.Code, w.Body)
			}
			x.wantReached(t, "after-auth", "after-role", "handler")
			if w := x.do(t, "GET", "/api/reports", "", cred); w.Code != http.StatusOK {
				t.Fatalf("reports: %d %s", w.Code, w.Body)
			}
			x.wantReached(t, "after-auth", "after-perm", "handler")
		})
	}
}

// relogin logs in under StrategyJWT and returns the bearer header.
func (x *app) relogin(t *testing.T, email string) http.Header {
	t.Helper()
	w := x.do(t, "POST", "/auth/login", `{"email":"`+email+`","password":"`+password+`"}`, nil)
	var body map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	return http.Header{"Authorization": {"Bearer " + body["access_token"].(string)}}
}

func signingKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Cookie strategy: a cross-origin state-changing request is refused
// (CSRF) and stops the chain too.
func TestMiddlewareCSRF(t *testing.T) {
	x := newApp(t, goauth.StrategyCookie)
	cred, _ := x.signIn(t, goauth.StrategyCookie, "ada@example.com")
	cred.Set("Sec-Fetch-Site", "cross-site")
	if w := x.do(t, "POST", "/api/me", "{}", cred); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST: %d %s", w.Code, w.Body)
	}
	x.wantReached(t)
	cred.Set("Sec-Fetch-Site", "same-origin")
	if w := x.do(t, "POST", "/api/me", "{}", cred); w.Code != http.StatusOK {
		t.Fatalf("same-origin POST: %d %s", w.Code, w.Body)
	}
	x.wantReached(t, "after-auth", "handler")
}

// The rest of the chain runs inside mw's next, as in net/http, so code a
// middleware runs after next sees the handler's work done.
func TestMiddlewareRunsChainInsideNext(t *testing.T) {
	var order []string
	around := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
			order = append(order, "after next")
		})
	}
	e := gin.New()
	e.GET("/", goauthgin.Middleware(around), func(c *gin.Context) {
		order = append(order, "handler")
		c.Status(http.StatusNoContent)
	})
	e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), "GET", "/", nil))
	if strings.Join(order, ",") != "handler,after next" {
		t.Fatalf("order = %v", order)
	}
}
