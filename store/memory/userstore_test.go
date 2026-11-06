package memory_test

import (
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
	"github.com/davicafu/goauth/storetest"
)

func TestUserStore(t *testing.T) {
	storetest.TestUserStore(t, func(*testing.T) goauth.UserStore {
		return memory.NewUserStore()
	})
}
