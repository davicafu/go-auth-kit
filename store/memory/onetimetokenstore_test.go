package memory_test

import (
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
	"github.com/davicafu/goauth/storetest"
)

func TestOneTimeTokenStore(t *testing.T) {
	storetest.TestOneTimeTokenStore(t, func(*testing.T) goauth.OneTimeTokenStore {
		return memory.NewOneTimeTokenStore()
	})
}
