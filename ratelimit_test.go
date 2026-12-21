package goauth_test

import (
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestMemoryRateLimiter(t *testing.T) {
	storetest.TestRateLimiter(t, func(*testing.T) goauth.RateLimiter {
		return goauth.NewMemoryRateLimiter()
	})
}
