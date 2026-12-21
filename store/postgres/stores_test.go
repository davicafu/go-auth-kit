package postgres_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/postgres"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestSessionStore(t *testing.T) {
	storetest.TestSessionStore(t, func(t *testing.T) goauth.SessionStore {
		return postgres.NewSessionStore(newDB(t))
	})
}

func TestRefreshTokenStore(t *testing.T) {
	storetest.TestRefreshTokenStore(t, func(t *testing.T) goauth.RefreshTokenStore {
		return postgres.NewRefreshTokenStore(newDB(t))
	})
}

func TestOneTimeTokenStore(t *testing.T) {
	storetest.TestOneTimeTokenStore(t, func(t *testing.T) goauth.OneTimeTokenStore {
		return postgres.NewOneTimeTokenStore(newDB(t))
	})
}

func TestRoleStore(t *testing.T) {
	storetest.TestRoleStore(t, func(t *testing.T) goauth.RoleStore {
		return postgres.NewRoleStore(newDB(t))
	})
}

func TestOAuthIdentityStore(t *testing.T) {
	storetest.TestOAuthIdentityStore(t, func(t *testing.T) goauth.OAuthIdentityStore {
		return postgres.NewOAuthIdentityStore(newDB(t))
	})
}

func TestPasskeyStore(t *testing.T) {
	storetest.TestPasskeyStore(t, func(t *testing.T) goauth.PasskeyStore {
		return postgres.NewPasskeyStore(newDB(t))
	})
}
