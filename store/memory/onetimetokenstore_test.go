package memory_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestOneTimeTokenStore(t *testing.T) {
	storetest.TestOneTimeTokenStore(t, func(*testing.T) goauth.OneTimeTokenStore {
		return memory.NewOneTimeTokenStore()
	})
}
