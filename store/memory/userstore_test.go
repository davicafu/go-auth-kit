package memory_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestUserStore(t *testing.T) {
	storetest.TestUserStore(t, func(*testing.T) goauth.UserStore {
		return memory.NewUserStore()
	})
}
