// Command nethttp serves an API protected by goauth with only net/http.
//
// Run it with go run . and open http://localhost:8080. It keeps users in
// memory; see the store/postgres and store/redis modules for real stores.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

func main() {
	a, err := goauth.New(goauth.Config{
		Strategy:        goauth.StrategyCookie,
		Users:           memory.NewUserStore(),
		Sessions:        memory.NewSessionStore(),
		Roles:           memory.NewRoleStore(),
		RolePermissions: map[string][]string{"admin": {"reports:read"}},
		// Plain HTTP on localhost only; never in production.
		Cookie: goauth.CookieConfig{Insecure: true},
	})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              "localhost:8080",
		Handler:           routes(a),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

// routes mounts the auth endpoints under /auth and protects /api.
func routes(a *goauth.Auth) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	mux.Handle("GET /.well-known/jwks.json", a.JWKSHandler()) // 404 under StrategyCookie
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })

	mux.Handle("GET /api/me", a.Authenticate(http.HandlerFunc(me)))
	mux.Handle("GET /api/admin", a.Authenticate(a.RequireRole("admin")(http.HandlerFunc(admin))))
	return mux
}

func me(w http.ResponseWriter, r *http.Request) {
	id, _ := goauth.FromContext(r.Context())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"user_id": id.UserID, "email": id.Email})
}

func admin(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("welcome, admin")) }
