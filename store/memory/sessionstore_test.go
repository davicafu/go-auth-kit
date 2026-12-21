package memory_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestSessionStore(t *testing.T) {
	storetest.TestSessionStore(t, func(*testing.T) goauth.SessionStore {
		return memory.NewSessionStore()
	})
}

func TestRefreshTokenStore(t *testing.T) {
	storetest.TestRefreshTokenStore(t, func(*testing.T) goauth.RefreshTokenStore {
		return memory.NewRefreshTokenStore()
	})
}
