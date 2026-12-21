package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

func newAuth(t *testing.T, strategy goauth.Strategy) *goauth.Auth {
	t.Helper()
	cfg := goauth.Config{
		Strategy:        strategy,
		Users:           memory.NewUserStore(),
		Roles:           memory.NewRoleStore(),
		RolePermissions: map[string][]string{"admin": {"reports:read"}},
		Password:        goauth.PasswordConfig{BcryptCost: 4},
	}
	if strategy == goauth.StrategyJWT {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		cfg.RefreshTokens = memory.NewRefreshTokenStore()
		cfg.JWT = goauth.JWTConfig{SigningKey: key, Issuer: "https://auth.example.com", Audience: "api"}
	} else {
		cfg.Sessions = memory.NewSessionStore()
	}
	a, err := goauth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func do(t *testing.T, h http.Handler, method, path, body string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, "https://api.example.com"+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		r.Header[k] = v
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestExample(t *testing.T) {
	for name, strategy := range map[string]goauth.Strategy{"cookie": goauth.StrategyCookie, "jwt": goauth.StrategyJWT} {
		t.Run(name, func(t *testing.T) {
			a := newAuth(t, strategy)
			h := routes(a)
			if w := do(t, h, "GET", "/health", "", nil); w.Code != http.StatusOK {
				t.Fatalf("health: %d", w.Code)
			}
			if w := do(t, h, "GET", "/api/me", "", nil); w.Code != http.StatusUnauthorized {
				t.Fatalf("anonymous: %d", w.Code)
			}

			creds := `{"email":"ada@example.com","password":"correct horse battery"}` // #nosec G101 -- a test user's password
			reg := do(t, h, "POST", "/auth/register", creds, nil)
			var user map[string]string
			if reg.Code != http.StatusCreated || json.Unmarshal(reg.Body.Bytes(), &user) != nil {
				t.Fatalf("register: %d %s", reg.Code, reg.Body)
			}
			login := func() http.Header {
				w := do(t, h, "POST", "/auth/login", creds, nil)
				if w.Code != http.StatusOK {
					t.Fatalf("login: %d %s", w.Code, w.Body)
				}
				if strategy == goauth.StrategyCookie {
					c := w.Result().Cookies()[0]
					return http.Header{"Cookie": {c.Name + "=" + c.Value}}
				}
				var tok map[string]any
				_ = json.Unmarshal(w.Body.Bytes(), &tok)
				return http.Header{"Authorization": {"Bearer " + tok["access_token"].(string)}}
			}
			cred := login()

			w := do(t, h, "GET", "/api/me", "", cred)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), user["user_id"]) {
				t.Fatalf("me: %d %s", w.Code, w.Body)
			}
			if w := do(t, h, "GET", "/api/admin", "", cred); w.Code != http.StatusForbidden {
				t.Fatalf("admin without role: %d", w.Code)
			}
			if err := a.AssignRole(context.Background(), user["user_id"], "admin"); err != nil {
				t.Fatal(err)
			}
			if strategy == goauth.StrategyJWT {
				cred = login() // roles are signed into the token at login
			}
			if w := do(t, h, "GET", "/api/admin", "", cred); w.Code != http.StatusOK || w.Body.String() != "welcome, admin" {
				t.Fatalf("admin: %d %s", w.Code, w.Body)
			}
			if strategy == goauth.StrategyJWT {
				if w := do(t, h, "GET", "/.well-known/jwks.json", "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"keys"`) {
					t.Fatalf("jwks: %d %s", w.Code, w.Body)
				}
			}
		})
	}
}
