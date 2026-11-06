package memory_test

import (
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
	"github.com/davicafu/goauth/storetest"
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
