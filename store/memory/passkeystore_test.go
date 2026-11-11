package memory_test

import (
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
	"github.com/davicafu/goauth/storetest"
)

func TestPasskeyStore(t *testing.T) {
	storetest.TestPasskeyStore(t, func(*testing.T) goauth.PasskeyStore {
		return memory.NewPasskeyStore()
	})
}
