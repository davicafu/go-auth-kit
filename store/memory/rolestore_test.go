package memory_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestRoleStore(t *testing.T) {
	storetest.TestRoleStore(t, func(*testing.T) goauth.RoleStore {
		return memory.NewRoleStore()
	})
}
