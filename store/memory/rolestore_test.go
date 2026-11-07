package memory_test

import (
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/store/memory"
	"github.com/davicafu/goauth/storetest"
)

func TestRoleStore(t *testing.T) {
	storetest.TestRoleStore(t, func(*testing.T) goauth.RoleStore {
		return memory.NewRoleStore()
	})
}
