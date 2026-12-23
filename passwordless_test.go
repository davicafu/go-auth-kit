package goauth_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

func passwordOff(c *goauth.Config) { c.Password.Disabled = true }

// FR-42: turning the password off removes every way to use one, even with
// PasswordReset configured and for an account that already has a password.
func TestPasswordDisabled_RemovesPasswordFlows(t *testing.T) {
	ctx := context.Background()
	users := memory.NewUserStore()
	sameUsers := func(c *goauth.Config) { c.Users = users }
	before, _ := resetEnv(t, goauth.StrategyCookie, sameUsers)
	before.register(t, "ada@example.com")

	e, m := resetEnv(t, goauth.StrategyCookie, sameUsers, passwordOff)
	creds := map[string]string{"email": "ada@example.com", "password": testPassword}
	for _, path := range []string{"/register", "/login", "/password/forgot", "/password/reset"} {
		wantStatus(t, e.do(t, "POST", "/auth"+path, creds), http.StatusNotFound)
	}

	_, registerErr := e.auth.Register(ctx, "new@example.com", testPassword)
	_, loginErr := e.auth.Login(ctx, "ada@example.com", testPassword)
	for name, err := range map[string]error{
		"Register":             registerErr,
		"Login":                loginErr,
		"RequestPasswordReset": e.auth.RequestPasswordReset(ctx, "ada@example.com"),
		"ResetPassword":        e.auth.ResetPassword(ctx, "token", testPassword),
	} {
		if !errors.Is(err, goauth.ErrNotEnabled) {
			t.Errorf("%s: got %v, want ErrNotEnabled", name, err)
		}
	}
	if mails := m.take(); len(mails) != 0 {
		t.Fatalf("emails = %+v", mails)
	}
}

// FR-42: a config in which nobody could sign in for the first time is
// refused.
func TestPasswordDisabled_NeedsAnotherFirstSignIn(t *testing.T) {
	magicOnly := func(c *goauth.Config) {
		emailLinks(&recordingMailer{}, memory.NewOneTimeTokenStore())(c)
		c.PasswordReset = goauth.EmailLinkConfig{}
	}
	resetOnly := func(c *goauth.Config) {
		emailLinks(&recordingMailer{}, memory.NewOneTimeTokenStore())(c)
		c.MagicLink = goauth.EmailLinkConfig{}
	}
	cases := map[string]struct {
		mutate func(*goauth.Config)
		ok     bool
	}{
		"nothing else":        {func(*goauth.Config) {}, false},
		"passkeys only":       {withPasskeys, false},
		"password reset only": {resetOnly, false},
		"magic link":          {magicOnly, true},
		"oauth":               {withOAuth(newFakeProvider("fake")), true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := cookieConfig(memory.NewUserStore(), memory.NewSessionStore())
			tc.mutate(&cfg)
			passwordOff(&cfg)
			_, err := goauth.New(cfg)
			if tc.ok && err != nil {
				t.Fatalf("New: %v", err)
			}
			if !tc.ok && !errors.Is(err, goauth.ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// FR-43: an account created from an email has no password.
func TestCreateUser(t *testing.T) {
	ctx := context.Background()
	e, m := resetEnv(t, goauth.StrategyCookie)
	id, err := e.auth.CreateUser(ctx, " Ada@Example.com ")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	u, err := e.users.GetByEmail(ctx, "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if id.UserID == "" || id.UserID != u.ID || id.Email != u.Email || u.PasswordHash != "" ||
		u.Disabled() || !u.CreatedAt.Equal(e.clock.Now()) || !u.UpdatedAt.Equal(e.clock.Now()) {
		t.Fatalf("identity = %+v, user = %+v", id, u)
	}
	if mails := m.take(); len(mails) != 0 {
		t.Fatalf("CreateUser sent emails: %+v", mails)
	}

	if _, err := e.auth.CreateUser(ctx, "ADA@example.com"); !errors.Is(err, goauth.ErrEmailTaken) {
		t.Fatalf("same email: got %v, want ErrEmailTaken", err)
	}
	if _, err := e.auth.CreateUser(ctx, "not-an-email"); !errors.Is(err, goauth.ErrInvalidEmail) {
		t.Fatalf("bad email: got %v, want ErrInvalidEmail", err)
	}
	for _, password := range []string{"", testPassword} {
		if _, err := e.auth.Login(ctx, "ada@example.com", password); !errors.Is(err, goauth.ErrInvalidCredentials) {
			t.Fatalf("Login(%q): got %v, want ErrInvalidCredentials", password, err)
		}
	}

	// With the password on, a reset gives the account its first password.
	tok := linkToken(t, e.forgot(t, m, "ada@example.com")[0])
	wantStatus(t, e.resetPassword(t, tok, newPassword), http.StatusNoContent)
	if _, err := e.auth.Login(ctx, "ada@example.com", newPassword); err != nil {
		t.Fatalf("Login after reset: %v", err)
	}
}

// FR-42, FR-43: without passwords, an account created from an email signs
// in with an emailed link.
func TestCreateUser_SignsInWithMagicLink(t *testing.T) {
	for name, strategy := range strategies {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e, m := resetEnv(t, strategy, passwordOff)
			id, err := e.auth.CreateUser(ctx, "ada@example.com")
			if err != nil {
				t.Fatal(err)
			}
			if err := e.auth.RequestMagicLink(ctx, id.Email); err != nil {
				t.Fatal(err)
			}
			w := e.verifyMagicLink(t, linkToken(t, m.take()[0]))
			wantStatus(t, w, http.StatusOK)
			var cred reqOpt
			if strategy == goauth.StrategyJWT {
				cred = withBearer(decode(t, w)["access_token"].(string))
			} else {
				cred = withCookie(sessionCookie(t, w))
			}
			if me := decode(t, e.do(t, "GET", "/auth/me", nil, cred)); me["user_id"] != id.UserID {
				t.Fatalf("/me = %v, want user %s", me, id.UserID)
			}
		})
	}
}

// D18 holds for these accounts too: OAuth never opens one by its email.
func TestCreateUser_IsNotLinkedByEmail(t *testing.T) {
	e, p := oauthEnv(t, goauth.StrategyCookie, passwordOff)
	if _, err := e.auth.CreateUser(context.Background(), "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	wantOAuthError(t, e.oauth(t, p, verified("1", "ada@example.com")), "account_exists")
}
