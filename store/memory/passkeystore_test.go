package memory_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestPasskeyStore(t *testing.T) {
	storetest.TestPasskeyStore(t, func(*testing.T) goauth.PasskeyStore {
		return memory.NewPasskeyStore()
	})
}
