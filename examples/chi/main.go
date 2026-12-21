// Command chi serves an API protected by goauth with chi.
//
// Run it with go run . and open http://localhost:8080. It keeps users in
// memory; see the store/postgres and store/redis modules for real stores.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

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

// routes mounts the auth endpoints under /auth and protects /api. chi
// takes goauth's net/http middleware and handler as they are.
func routes(a *goauth.Auth) http.Handler {
	r := chi.NewRouter()
	r.Mount("/auth", http.StripPrefix("/auth", a.Handler()))
	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })

	r.Route("/api", func(r chi.Router) {
		r.Use(a.Authenticate)
		r.Get("/me", func(w http.ResponseWriter, r *http.Request) {
			id, _ := goauth.FromContext(r.Context())
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"user_id": id.UserID, "email": id.Email})
		})
		r.With(a.RequireRole("admin")).Get("/admin", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("welcome, admin"))
		})
	})
	return r
}
