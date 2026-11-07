package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/postgres"
)

// TestAuthOnPostgres runs the core flows over HTTP with every store on
// Postgres: register, login, a role check, /me and logout.
func TestAuthOnPostgres(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, strategy := range map[string]goauth.Strategy{"cookie": goauth.StrategyCookie, "jwt": goauth.StrategyJWT} {
		t.Run(name, func(t *testing.T) {
			db := newDB(t)
			cfg := goauth.Config{
				Strategy:        strategy,
				Users:           postgres.NewUserStore(db),
				Roles:           postgres.NewRoleStore(db),
				RolePermissions: map[string][]string{"viewer": {"reports:read"}},
				Password:        goauth.PasswordConfig{BcryptCost: 4},
			}
			if strategy == goauth.StrategyJWT {
				cfg.RefreshTokens = postgres.NewRefreshTokenStore(db)
				cfg.JWT = goauth.JWTConfig{SigningKey: key, Issuer: "https://auth.example.com", Audience: "api"}
			} else {
				cfg.Sessions = postgres.NewSessionStore(db)
			}
			a, err := goauth.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
			mux.Handle("GET /reports", a.Authenticate(a.RequirePermission("reports:read")(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))))

			do := func(method, path string, body any, auth func(*http.Request)) *httptest.ResponseRecorder {
				t.Helper()
				var buf bytes.Buffer
				if body != nil {
					_ = json.NewEncoder(&buf).Encode(body)
				}
				r := httptest.NewRequestWithContext(context.Background(), method, path, &buf)
				if body != nil {
					r.Header.Set("Content-Type", "application/json")
				}
				if auth != nil {
					auth(r)
				}
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				return w
			}
			want := func(w *httptest.ResponseRecorder, code int) {
				t.Helper()
				if w.Code != code {
					t.Fatalf("status = %d, want %d; body %s", w.Code, code, w.Body.String())
				}
			}

			creds := map[string]string{"email": "ada@example.com", "password": "correct horse"}
			w := do("POST", "/auth/register", creds, nil)
			want(w, http.StatusCreated)
			var reg struct {
				UserID string `json:"user_id"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &reg)
			if err := a.AssignRole(context.Background(), reg.UserID, "viewer"); err != nil {
				t.Fatal(err)
			}

			w = do("POST", "/auth/login", creds, nil)
			want(w, http.StatusOK)
			var auth func(*http.Request)
			var refresh string
			if strategy == goauth.StrategyJWT {
				var tok struct {
					Access  string `json:"access_token"`
					Refresh string `json:"refresh_token"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &tok)
				refresh = tok.Refresh
				auth = func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok.Access) }
			} else {
				c := w.Result().Cookies()[0]
				auth = func(r *http.Request) { r.AddCookie(c) }
			}

			want(do("GET", "/reports", nil, auth), http.StatusOK)
			w = do("GET", "/auth/me", nil, auth)
			want(w, http.StatusOK)
			var me struct{ Roles, Permissions []string }
			_ = json.Unmarshal(w.Body.Bytes(), &me)
			if len(me.Roles) != 1 || me.Roles[0] != "viewer" || len(me.Permissions) != 1 {
				t.Fatalf("/me = %s", w.Body.String())
			}

			if strategy == goauth.StrategyJWT {
				want(do("POST", "/auth/logout", map[string]string{"refresh_token": refresh}, nil), http.StatusNoContent)
				want(do("POST", "/auth/refresh", map[string]string{"refresh_token": refresh}, nil), http.StatusUnauthorized)
			} else {
				want(do("POST", "/auth/logout", nil, auth), http.StatusNoContent)
				want(do("GET", "/auth/me", nil, auth), http.StatusUnauthorized)
			}
		})
	}
}
