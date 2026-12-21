package memory_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestOAuthIdentityStore(t *testing.T) {
	storetest.TestOAuthIdentityStore(t, func(*testing.T) goauth.OAuthIdentityStore {
		return memory.NewOAuthIdentityStore()
	})
}
