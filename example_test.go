package goauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/oauth"
	"github.com/davicafu/goauth/store/memory"
)

// Example wires goauth with the JWT strategy and in-memory stores. It is
// compiled by go test and mirrored in the README quickstart.
func Example() {
	// In production, load a persistent key instead of generating one.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	a, err := goauth.New(goauth.Config{
		Strategy:      goauth.StrategyJWT, // or goauth.StrategyCookie with Sessions
		Users:         memory.NewUserStore(),
		RefreshTokens: memory.NewRefreshTokenStore(),
		Roles:         memory.NewRoleStore(), // who holds which role
		RolePermissions: map[string][]string{ // what each role may do; changes go through code review
			"admin":  {"reports:read", "users:manage"},
			"viewer": {"reports:read"},
		},
		JWT: goauth.JWTConfig{
			SigningKey: key,
			Issuer:     "https://auth.example.com",
			Audience:   "example-api",
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	mux.Handle("GET /.well-known/jwks.json", a.JWKSHandler())
	mux.Handle("GET /hello", a.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := goauth.FromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]string{"hello": id.Email})
	})))
	mux.Handle("GET /reports", a.Authenticate(a.RequirePermission("reports:read")(reportsHandler()))) // 403 without it

	_ = mux // http.ListenAndServe(":8080", mux)
}

func reportsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("reports")) })
}

// logMailer stands in for the application's email sender: it would render
// e.Kind's template in the user's language and send it through a provider.
type logMailer struct{}

func (logMailer) Send(_ context.Context, e goauth.Email) error {
	log.Printf("send %s email to %s", e.Kind, e.To) // never log e.URL: it carries the token
	return nil
}

// Example_emailLinks turns on password reset and magic-link login. Each
// is enabled by its URL, the application page the emailed link opens;
// that page POSTs the token to /auth/password/reset or
// /auth/magic-link/verify.
func Example_emailLinks() {
	a, err := goauth.New(goauth.Config{
		Strategy:      goauth.StrategyCookie,
		Users:         memory.NewUserStore(),
		Sessions:      memory.NewSessionStore(),
		Mailer:        logMailer{},
		OneTimeTokens: memory.NewOneTimeTokenStore(),
		PasswordReset: goauth.EmailLinkConfig{URL: "https://app.example.com/reset"},   // 30 min by default
		MagicLink:     goauth.EmailLinkConfig{URL: "https://app.example.com/sign-in"}, // 15 min by default
	})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: ":8080", Handler: http.StripPrefix("/auth", a.Handler()), ReadHeaderTimeout: 5 * time.Second}
	_ = srv // go srv.ListenAndServe()

	// On shutdown, stop the server first, then let pending emails finish.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	_ = a.Flush(ctx)
}

// Example_oauth turns on sign-in with GitHub and Google. Register
// https://api.example.com/auth/oauth/github/callback (and .../google/...)
// with each provider. A "Sign in with GitHub" link points at
// /auth/oauth/github/login; the browser ends on RedirectURL.
func Example_oauth() {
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
