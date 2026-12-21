// Command echo serves an API protected by goauth with echo v5.
//
// Run it with go run . and open http://localhost:8080. It keeps users in
// memory; see the store/postgres and store/redis modules for real stores.
package main

import (
	"log"
	"net/http"
	"time"

	"github.com/labstack/echo/v5"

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
// echo.WrapMiddleware runs goauth's middleware and stops the chain when it
// refuses a request; echo v4 has the same two calls.
func routes(a *goauth.Auth) http.Handler {
	e := echo.New()
	e.Any("/auth/*", echo.WrapHandler(http.StripPrefix("/auth", a.Handler())))
	e.GET("/health", func(c *echo.Context) error { return c.String(http.StatusOK, "ok") })

	api := e.Group("/api", echo.WrapMiddleware(a.Authenticate))
	api.GET("/me", func(c *echo.Context) error {
		id, _ := goauth.FromContext(c.Request().Context())
		return c.JSON(http.StatusOK, map[string]string{"user_id": id.UserID, "email": id.Email})
	})
	api.GET("/admin", func(c *echo.Context) error {
		return c.String(http.StatusOK, "welcome, admin")
	}, echo.WrapMiddleware(a.RequireRole("admin")))
	return e
}
