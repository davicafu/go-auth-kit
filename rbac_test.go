package goauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

func TestNewRejectsInvalidRBACConfig(t *testing.T) {
	cases := map[string]func(*goauth.Config){
		"role permissions without a role store": func(c *goauth.Config) { c.Roles = nil },
		"role store without role permissions":   func(c *goauth.Config) { c.RolePermissions = nil },
		"empty role name": func(c *goauth.Config) {
			c.RolePermissions = map[string][]string{"": {"reports:read"}}
		},
		"empty permission name": func(c *goauth.Config) {
			c.RolePermissions = map[string][]string{"viewer": {""}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
			cfg.Roles = memory.NewRoleStore()
			cfg.RolePermissions = testRolePermissions()
			mutate(&cfg)
			if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
				t.Fatalf("New: got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestNewAcceptsRBACOff(t *testing.T) {
	if _, err := goauth.New(cookieConfig(memory.NewUserStore(), memory.NewSessionStore())); err != nil {
		t.Fatalf("New without RBAC: %v", err)
	}
}

func TestAssignRole(t *testing.T) {
	ctx := context.Background()

	t.Run("declared role is stored and can be unassigned", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		id := e.register(t, "ana@example.com")["user_id"].(string)
		if err := e.auth.AssignRole(ctx, id, "editor"); err != nil {
			t.Fatalf("AssignRole: %v", err)
		}
		if got, _ := e.roles.Roles(ctx, id); !slices.Equal(got, []string{"editor"}) {
			t.Fatalf("stored roles = %v, want [editor]", got)
		}
		if err := e.auth.UnassignRole(ctx, id, "editor"); err != nil {
			t.Fatalf("UnassignRole: %v", err)
		}
		if got, _ := e.roles.Roles(ctx, id); len(got) != 0 {
			t.Fatalf("stored roles after unassign = %v, want none", got)
		}
	})

	t.Run("undeclared role is rejected", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		id := e.register(t, "ana@example.com")["user_id"].(string)
		if err := e.auth.AssignRole(ctx, id, "root"); !errors.Is(err, goauth.ErrUnknownRole) {
			t.Fatalf("AssignRole: got %v, want ErrUnknownRole", err)
		}
		if err := e.auth.UnassignRole(ctx, id, "root"); !errors.Is(err, goauth.ErrUnknownRole) {
			t.Fatalf("UnassignRole: got %v, want ErrUnknownRole", err)
		}
		if got, _ := e.roles.Roles(ctx, id); len(got) != 0 {
			t.Fatalf("stored roles = %v, want none", got)
		}
	})

	t.Run("unknown user is rejected", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		if err := e.auth.AssignRole(ctx, "missing", "editor"); !errors.Is(err, goauth.ErrUserNotFound) {
			t.Fatalf("AssignRole: got %v, want ErrUserNotFound", err)
		}
	})

	t.Run("with RBAC off every role is unknown", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie, rbacOff)
		id := e.register(t, "ana@example.com")["user_id"].(string)
		if err := e.auth.AssignRole(ctx, id, "editor"); !errors.Is(err, goauth.ErrUnknownRole) {
			t.Fatalf("AssignRole: got %v, want ErrUnknownRole", err)
		}
	})
}

func rbacOff(c *goauth.Config) { c.Roles, c.RolePermissions = nil, nil }

// login logs in under e's strategy and returns the credential to send.
func (e *env) login(t *testing.T, strategy goauth.Strategy, email string) reqOpt {
	t.Helper()
	if strategy == goauth.StrategyJWT {
		access, _ := e.loginJWT(t, email)
		return withBearer(access)
	}
	return withCookie(e.loginCookie(t, email))
}

// protect mounts an authenticated handler behind mw at path.
func (e *env) protect(path string, mw func(http.Handler) http.Handler) {
	e.mux.Handle(path, e.auth.Authenticate(mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))))
}

// userWithRoles registers a user and assigns the roles.
func (e *env) userWithRoles(t *testing.T, email string, roles ...string) string {
	t.Helper()
	id := e.register(t, email)["user_id"].(string)
	for _, r := range roles {
		if err := e.auth.AssignRole(context.Background(), id, r); err != nil {
			t.Fatalf("AssignRole(%q): %v", r, err)
		}
	}
	return id
}

var strategies = map[string]goauth.Strategy{"cookie": goauth.StrategyCookie, "jwt": goauth.StrategyJWT}

func TestRequirePermission(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, strategy)
			e.protect("/read", e.auth.RequirePermission("reports:read"))
			e.protect("/write", e.auth.RequirePermission("reports:write"))
			e.protect("/any", e.auth.RequirePermission("users:manage", "reports:read"))
			e.protect("/all", e.auth.RequireAllPermissions("reports:read", "reports:write"))

			e.userWithRoles(t, "viewer@example.com", "viewer")
			e.userWithRoles(t, "editor@example.com", "editor")
			e.userWithRoles(t, "nobody@example.com")
			viewer := e.login(t, strategy, "viewer@example.com")
			editor := e.login(t, strategy, "editor@example.com")
			nobody := e.login(t, strategy, "nobody@example.com")

			wantStatus(t, e.do(t, "GET", "/read", nil, viewer), http.StatusOK)
			wantError(t, e.do(t, "GET", "/write", nil, viewer), http.StatusForbidden, "forbidden")
			wantStatus(t, e.do(t, "GET", "/any", nil, viewer), http.StatusOK)
			wantError(t, e.do(t, "GET", "/all", nil, viewer), http.StatusForbidden, "forbidden")
			wantStatus(t, e.do(t, "GET", "/all", nil, editor), http.StatusOK)
			wantError(t, e.do(t, "GET", "/read", nil, nobody), http.StatusForbidden, "forbidden")
			wantError(t, e.do(t, "GET", "/read", nil), http.StatusUnauthorized, "unauthenticated")
		})
	}
}

func TestRequireRole(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, strategy)
			e.protect("/admin", e.auth.RequireRole("admin"))
			e.protect("/staff", e.auth.RequireRole("admin", "editor"))
			e.protect("/both", e.auth.RequireAllRoles("editor", "viewer"))

			e.userWithRoles(t, "editor@example.com", "editor")
			e.userWithRoles(t, "two@example.com", "editor", "viewer")
			editor := e.login(t, strategy, "editor@example.com")
			two := e.login(t, strategy, "two@example.com")

			wantError(t, e.do(t, "GET", "/admin", nil, editor), http.StatusForbidden, "forbidden")
			wantStatus(t, e.do(t, "GET", "/staff", nil, editor), http.StatusOK)
			wantError(t, e.do(t, "GET", "/both", nil, editor), http.StatusForbidden, "forbidden")
			wantStatus(t, e.do(t, "GET", "/both", nil, two), http.StatusOK)
		})
	}
}

func TestRequireWithoutAuthenticateFailsClosed(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	e.mux.Handle("/bare", e.auth.RequireRole("admin")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	wantError(t, e.do(t, "GET", "/bare", nil), http.StatusUnauthorized, "unauthenticated")
}

func TestRequirePanicsOnInvalidNames(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	off := newEnv(t, goauth.StrategyCookie, rbacOff)
	cases := map[string]func(){
		"no roles":              func() { e.auth.RequireRole() },
		"no permissions":        func() { e.auth.RequireAllPermissions() },
		"undeclared role":       func() { e.auth.RequireAllRoles("viewer", "root") },
		"permission nobody has": func() { e.auth.RequirePermission("reports:delete") },
		"RBAC off":              func() { off.auth.RequirePermission("reports:read") },
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("did not panic")
				}
			}()
			call()
		})
	}
}

func TestRoleChangesTakeEffect(t *testing.T) {
	ctx := context.Background()

	t.Run("cookie: on the next request", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		e.protect("/read", e.auth.RequirePermission("reports:read"))
		id := e.userWithRoles(t, "ana@example.com", "viewer")
		c := e.login(t, goauth.StrategyCookie, "ana@example.com")
		wantStatus(t, e.do(t, "GET", "/read", nil, c), http.StatusOK)

		if err := e.auth.UnassignRole(ctx, id, "viewer"); err != nil {
			t.Fatal(err)
		}
		wantError(t, e.do(t, "GET", "/read", nil, c), http.StatusForbidden, "forbidden")
		if err := e.auth.AssignRole(ctx, id, "viewer"); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, e.do(t, "GET", "/read", nil, c), http.StatusOK)
	})

	t.Run("jwt: after refresh", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyJWT)
		e.protect("/read", e.auth.RequirePermission("reports:read"))
		id := e.userWithRoles(t, "ana@example.com", "viewer")
		access, refresh := e.loginJWT(t, "ana@example.com")
		wantStatus(t, e.do(t, "GET", "/read", nil, withBearer(access)), http.StatusOK)

		if err := e.auth.UnassignRole(ctx, id, "viewer"); err != nil {
			t.Fatal(err)
		}
		// The issued token keeps its roles until it expires (documented).
		wantStatus(t, e.do(t, "GET", "/read", nil, withBearer(access)), http.StatusOK)
		access = e.refresh(t, refresh)
		wantError(t, e.do(t, "GET", "/read", nil, withBearer(access)), http.StatusForbidden, "forbidden")

		if err := e.auth.AssignRole(ctx, id, "viewer"); err != nil {
			t.Fatal(err)
		}
		access = e.refresh(t, refresh)
		wantStatus(t, e.do(t, "GET", "/read", nil, withBearer(access)), http.StatusOK)
	})
}

func (e *env) refresh(t *testing.T, refresh string) string {
	t.Helper()
	w := e.do(t, "POST", "/auth/refresh", map[string]string{"refresh_token": refresh})
	wantStatus(t, w, http.StatusOK)
	return decode(t, w)["access_token"].(string)
}

func TestForgedRolesClaimIsRejected(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT)
	e.protect("/admin", e.auth.RequireRole("admin"))
	e.userWithRoles(t, "ana@example.com", "viewer")
	access, _ := e.loginJWT(t, "ana@example.com")

	parts := strings.Split(access, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(toStrings(claims["roles"]), []string{"viewer"}) {
		t.Fatalf("roles claim = %v, want [viewer]", claims["roles"])
	}
	claims["roles"] = []string{"admin"}
	forged, _ := json.Marshal(claims)
	parts[1] = base64.RawURLEncoding.EncodeToString(forged)

	wantError(t, e.do(t, "GET", "/admin", nil, withBearer(strings.Join(parts, "."))),
		http.StatusUnauthorized, "unauthenticated")
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestCan(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, strategy)
			e.mux.Handle("/can", e.auth.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]bool{
					"read":   e.auth.Can(r.Context(), "reports:read"),
					"manage": e.auth.Can(r.Context(), "users:manage"),
				})
			})))
			id := e.userWithRoles(t, "ana@example.com", "editor")
			// A role stored earlier and since removed from config grants nothing.
			if err := e.roles.Assign(context.Background(), id, "legacy"); err != nil {
				t.Fatal(err)
			}
			got := decode(t, e.do(t, "GET", "/can", nil, e.login(t, strategy, "ana@example.com")))
			if got["read"] != true || got["manage"] != false {
				t.Fatalf("Can = %v, want read true, manage false", got)
			}
		})
	}

	t.Run("no identity in context", func(t *testing.T) {
		e := newEnv(t, goauth.StrategyCookie)
		if e.auth.Can(context.Background(), "reports:read") {
			t.Fatal("Can without identity = true")
		}
	})
}

func TestDenialIsLogged(t *testing.T) {
	var logs bytes.Buffer
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) {
		c.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	})
	e.protect("/admin", e.auth.RequireRole("admin"))
	id := e.userWithRoles(t, "ana@example.com", "viewer")
	wantStatus(t, e.do(t, "GET", "/admin", nil, e.login(t, goauth.StrategyCookie, "ana@example.com")), http.StatusForbidden)

	out := logs.String()
	// Through the default audit sink, which writes to Config.Logger.
	for _, want := range []string{`"msg":"goauth.audit"`, `"event":"authz.denied"`, `"user_id":"` + id + `"`, `"path":"/admin"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log %q lacks %s", out, want)
		}
	}
}

func TestMeListsRolesAndPermissions(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, strategy)
			id := e.userWithRoles(t, "ana@example.com", "viewer", "editor")
			if err := e.roles.Assign(context.Background(), id, "legacy"); err != nil {
				t.Fatal(err)
			}
			e.userWithRoles(t, "bob@example.com")

			w := e.do(t, "GET", "/auth/me", nil, e.login(t, strategy, "ana@example.com"))
			wantStatus(t, w, http.StatusOK)
			var me struct {
				UserID      string   `json:"user_id"`
				Roles       []string `json:"roles"`
				Permissions []string `json:"permissions"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
				t.Fatal(err)
			}
			if me.UserID != id {
				t.Errorf("user_id = %q, want %q", me.UserID, id)
			}
			if want := []string{"editor", "viewer"}; !slices.Equal(me.Roles, want) {
				t.Errorf("roles = %v, want %v", me.Roles, want)
			}
			if want := []string{"reports:read", "reports:write"}; !slices.Equal(me.Permissions, want) {
				t.Errorf("permissions = %v, want %v", me.Permissions, want)
			}

			body := e.do(t, "GET", "/auth/me", nil, e.login(t, strategy, "bob@example.com")).Body.String()
			if !strings.Contains(body, `"roles":[]`) || !strings.Contains(body, `"permissions":[]`) {
				t.Errorf("user without roles: body %s, want empty roles and permissions lists", body)
			}
		})
	}
}

func TestRequireCopiesItsArguments(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	roles := []string{"admin"}
	e.protect("/admin", e.auth.RequireRole(roles...))
	perms := []string{"users:manage"}
	e.protect("/manage", e.auth.RequirePermission(perms...))
	roles[0], perms[0] = "viewer", "reports:read" // caller reuses its slices

	e.userWithRoles(t, "ana@example.com", "viewer")
	c := e.login(t, goauth.StrategyCookie, "ana@example.com")
	wantError(t, e.do(t, "GET", "/admin", nil, c), http.StatusForbidden, "forbidden")
	wantError(t, e.do(t, "GET", "/manage", nil, c), http.StatusForbidden, "forbidden")
}

func TestIdentityRolesCannotBeChangedThroughTheContext(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie)
	e.mux.Handle("/escalate", e.auth.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := goauth.FromContext(r.Context())
		id.Roles[0] = "admin"
		_ = json.NewEncoder(w).Encode(map[string]bool{"manage": e.auth.Can(r.Context(), "users:manage")})
	})))
	e.userWithRoles(t, "ana@example.com", "viewer")
	got := decode(t, e.do(t, "GET", "/escalate", nil, e.login(t, goauth.StrategyCookie, "ana@example.com")))
	if got["manage"] != false {
		t.Fatal("changing FromContext roles granted users:manage")
	}
}

// failingRoleStore fails every read, as an unavailable database would.
type failingRoleStore struct{ *memory.RoleStore }

func (failingRoleStore) Roles(context.Context, string) ([]string, error) {
	return nil, errors.New("role store down")
}

func TestCookieLoginDoesNotNeedTheRoleStore(t *testing.T) {
	e := newEnv(t, goauth.StrategyCookie, func(c *goauth.Config) { c.Roles = failingRoleStore{memory.NewRoleStore()} })
	e.register(t, "ana@example.com")
	w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ana@example.com", "password": testPassword})
	wantStatus(t, w, http.StatusOK)
	// Role checks still fail closed.
	wantError(t, e.do(t, "GET", "/auth/me", nil, withCookie(sessionCookie(t, w))), http.StatusInternalServerError, "internal_error")
}

func TestJWTLoginFailsClosedWithoutTheRoleStore(t *testing.T) {
	e := newEnv(t, goauth.StrategyJWT, func(c *goauth.Config) { c.Roles = failingRoleStore{memory.NewRoleStore()} })
	e.register(t, "ana@example.com")
	w := e.do(t, "POST", "/auth/login", map[string]string{"email": "ana@example.com", "password": testPassword})
	wantError(t, w, http.StatusInternalServerError, "internal_error")
}
