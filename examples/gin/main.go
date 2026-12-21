// Command gin serves an API protected by goauth with gin.
//
// Run it with go run . and open http://localhost:8080. It keeps users in
// memory; see the store/postgres and store/redis modules for real stores.
package main

import (
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	goauth "github.com/davicafu/go-auth-kit"
	goauthgin "github.com/davicafu/go-auth-kit/adapters/gin"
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
// goauthgin.Middleware runs goauth's middleware and aborts the chain when
// it refuses a request.
func routes(a *goauth.Auth) http.Handler {
	r := gin.New()
	r.Any("/auth/*path", gin.WrapH(http.StripPrefix("/auth", a.Handler())))
	r.GET("/health", func(c *gin.Context) { c.String(http.StatusOK, "ok") })

	api := r.Group("/api", goauthgin.Middleware(a.Authenticate))
	api.GET("/me", func(c *gin.Context) {
		id, _ := goauth.FromContext(c.Request.Context())
		c.JSON(http.StatusOK, gin.H{"user_id": id.UserID, "email": id.Email})
	})
	api.GET("/admin", goauthgin.Middleware(a.RequireRole("admin")), func(c *gin.Context) {
		c.String(http.StatusOK, "welcome, admin")
	})
	return r
}
