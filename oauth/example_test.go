package oauth_test

import (
	"log"
	"net/http"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/oauth"
	"github.com/davicafu/go-auth-kit/store/memory"
)

// Example_oauth turns on sign-in with GitHub and Google. Register
// https://api.example.com/auth/oauth/github/callback (and .../google/...)
// with each provider. A "Sign in with GitHub" link points at
// /auth/oauth/github/login; the browser ends on RedirectURL.
func Example() {
	a, err := goauth.New(goauth.Config{
		Strategy:      goauth.StrategyCookie,
		Users:         memory.NewUserStore(),
		Sessions:      memory.NewSessionStore(),
		OneTimeTokens: memory.NewOneTimeTokenStore(),
		OAuth: goauth.OAuthConfig{
			CallbackURL: "https://api.example.com/auth",
			RedirectURL: "https://app.example.com/after-login",
			Providers: []goauth.OAuthProvider{
				oauth.GitHub("github-client-id", "github-client-secret"), // from your secret store
				oauth.Google("google-client-id", "google-client-secret"),
			},
		},
		OAuthIdentities: memory.NewOAuthIdentityStore(),
	})
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
}
