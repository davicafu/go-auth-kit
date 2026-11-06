package goauth_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log"
	"net/http"

	"github.com/davicafu/goauth"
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

	_ = mux // http.ListenAndServe(":8080", mux)
}
