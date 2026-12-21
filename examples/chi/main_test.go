package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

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
	a, err := goauth.New(goauth.Config{
		Strategy:        goauth.StrategyCookie,
		Users:           memory.NewUserStore(),
		Sessions:        memory.NewSessionStore(),
		Roles:           memory.NewRoleStore(),
		RolePermissions: map[string][]string{"admin": {"reports:read"}},
		Password:        goauth.PasswordConfig{BcryptCost: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := routes(a)
	if w := do(t, h, "GET", "/health", "", nil); w.Code != http.StatusOK || w.Body.String() != "ok" {
		t.Fatalf("health: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "GET", "/api/me", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "GET", "/api/admin", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous admin: %d %s", w.Code, w.Body)
	}

	creds := `{"email":"ada@example.com","password":"correct horse battery"}` // #nosec G101 -- a test user's password
	reg := do(t, h, "POST", "/auth/register", creds, nil)
	var user map[string]string
	if reg.Code != http.StatusCreated || json.Unmarshal(reg.Body.Bytes(), &user) != nil {
		t.Fatalf("register: %d %s", reg.Code, reg.Body)
	}
	w := do(t, h, "POST", "/auth/login", creds, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	c := w.Result().Cookies()[0]
	cred := http.Header{"Cookie": {c.Name + "=" + c.Value}}

	if w := do(t, h, "GET", "/api/me", "", cred); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), user["user_id"]) {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "GET", "/api/admin", "", cred); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "welcome") {
		t.Fatalf("admin without role: %d %s", w.Code, w.Body)
	}
	if err := a.AssignRole(context.Background(), user["user_id"], "admin"); err != nil {
		t.Fatal(err)
	}
	if w := do(t, h, "GET", "/api/admin", "", cred); w.Code != http.StatusOK || w.Body.String() != "welcome, admin" {
		t.Fatalf("admin: %d %s", w.Code, w.Body)
	}
	// CSRF: a cross-site state-changing request to the auth endpoints is refused.
	cross := http.Header{"Cookie": cred["Cookie"], "Sec-Fetch-Site": {"cross-site"}}
	if w := do(t, h, "POST", "/auth/logout", "", cross); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site logout: %d %s", w.Code, w.Body)
	}
}
