// Package gin runs goauth's net/http middleware in gin.
//
// Mount the auth endpoints with gin.WrapH and protect routes with
// Middleware:
//
//	r.Any("/auth/*path", gin.WrapH(http.StripPrefix("/auth", a.Handler())))
//	api := r.Group("/api", goauthgin.Middleware(a.Authenticate))
//	api.GET("/admin", goauthgin.Middleware(a.RequireRole("admin")), adminHandler)
//
// Handlers read the user with goauth.FromContext(c.Request.Context()).
package gin

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Middleware returns a gin handler that runs mw, a goauth middleware such
// as Auth.Authenticate or the result of Auth.RequireRole. When mw lets the
// request through, the request it passes on (carrying the identity)
// replaces c.Request and the chain continues. When mw answers instead
// (401, 403), the chain is aborted, so no later handler runs.
//
// mw must write to the ResponseWriter it is given, not a wrapper of it;
// goauth's middleware does.
func Middleware(mw func(http.Handler) http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		passed := false
		mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			passed = true
			c.Request = r
			c.Next()
		})).ServeHTTP(c.Writer, c.Request)
		if !passed {
			c.Abort()
		}
	}
}
