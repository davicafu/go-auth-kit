package goauth_test

import (
	"testing"

	"github.com/davicafu/goauth"
	"github.com/davicafu/goauth/storetest"
)

func TestMemoryRateLimiter(t *testing.T) {
	storetest.TestRateLimiter(t, func(*testing.T) goauth.RateLimiter {
		return goauth.NewMemoryRateLimiter()
	})
}
