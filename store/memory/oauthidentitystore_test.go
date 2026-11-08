package memory_test

import (
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
	"github.com/davicafu/goauth/storetest"
)

func TestOAuthIdentityStore(t *testing.T) {
	storetest.TestOAuthIdentityStore(t, func(*testing.T) goauth.OAuthIdentityStore {
		return memory.NewOAuthIdentityStore()
	})
}
