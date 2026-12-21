package passkey_test

import (
	"log"
	"net/http"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/passkey"
	"github.com/davicafu/go-auth-kit/store/memory"
)

// Example turns on passkeys for https://app.example.com. A signed-in user
// POSTs /auth/passkeys/register/begin, passes options to
// navigator.credentials.create, and POSTs the session and the credential
// (PublicKeyCredential.toJSON()) to /auth/passkeys/register/finish.
// Signing in is the same with /auth/passkeys/login/* and
// navigator.credentials.get.
func Example() {
	ceremony, err := passkey.New(passkey.Config{
		RPID:          "example.com",
		RPDisplayName: "Example",
		RPOrigins:     []string{"https://app.example.com"},
	})
	if err != nil {
		log.Fatal(err)
	}
	a, err := goauth.New(goauth.Config{
		Strategy:      goauth.StrategyCookie,
		Users:         memory.NewUserStore(),
		Sessions:      memory.NewSessionStore(),
		OneTimeTokens: memory.NewOneTimeTokenStore(),
		Passkeys:      goauth.PasskeyConfig{Ceremony: ceremony},
		PasskeyStore:  memory.NewPasskeyStore(),
	})
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
}
