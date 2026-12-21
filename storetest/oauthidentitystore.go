package storetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestOAuthIdentityStore runs the OAuthIdentityStore contract. newStore
// must return an empty, isolated store for each call.
func TestOAuthIdentityStore(t *testing.T, newStore func(t *testing.T) goauth.OAuthIdentityStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	identity := func(provider, subject, userID string) goauth.OAuthIdentity {
		return goauth.OAuthIdentity{Provider: provider, Subject: subject, UserID: userID, CreatedAt: now}
	}

	t.Run("an identity is found by provider and subject", func(t *testing.T) {
		s := newStore(t)
		want := identity("github", "42", "u1")
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		got, err := s.Get(ctx, "github", "42")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Provider != want.Provider || got.Subject != want.Subject || got.UserID != want.UserID ||
			!got.CreatedAt.Equal(want.CreatedAt) {
			t.Fatalf("Get = %+v, want %+v", got, want)
		}
	})

	t.Run("missing identity", func(t *testing.T) {
		if _, err := newStore(t).Get(ctx, "github", "42"); !errors.Is(err, goauth.ErrIdentityNotFound) {
			t.Fatalf("got %v, want ErrIdentityNotFound", err)
		}
	})

	t.Run("providers are separate", func(t *testing.T) {
		s := newStore(t)
		if err := s.Create(ctx, identity("github", "42", "u1")); err != nil {
			t.Fatal(err)
		}
		if err := s.Create(ctx, identity("google", "42", "u2")); err != nil {
			t.Fatalf("same subject, other provider: %v", err)
		}
		if got, err := s.Get(ctx, "google", "42"); err != nil || got.UserID != "u2" {
			t.Fatalf("Get(google) = %+v, %v", got, err)
		}
		if _, err := s.Get(ctx, "gitlab", "42"); !errors.Is(err, goauth.ErrIdentityNotFound) {
			t.Fatalf("other provider: got %v, want ErrIdentityNotFound", err)
		}
	})

	t.Run("a duplicate identity is rejected and the first kept", func(t *testing.T) {
		s := newStore(t)
		if err := s.Create(ctx, identity("github", "42", "u1")); err != nil {
			t.Fatal(err)
		}
		if err := s.Create(ctx, identity("github", "42", "u2")); !errors.Is(err, goauth.ErrIdentityTaken) {
			t.Fatalf("duplicate: got %v, want ErrIdentityTaken", err)
		}
		if got, _ := s.Get(ctx, "github", "42"); got.UserID != "u1" {
			t.Fatalf("UserID = %q, want u1", got.UserID)
		}
	})

	t.Run("DeleteAllForUser removes only that user's identities", func(t *testing.T) {
		s := newStore(t)
		for _, i := range []goauth.OAuthIdentity{
			identity("github", "1", "u1"), identity("google", "2", "u1"), identity("github", "3", "u2"),
		} {
			if err := s.Create(ctx, i); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.DeleteAllForUser(ctx, "u1"); err != nil {
			t.Fatalf("DeleteAllForUser: %v", err)
		}
		for _, k := range [][2]string{{"github", "1"}, {"google", "2"}} {
			if _, err := s.Get(ctx, k[0], k[1]); !errors.Is(err, goauth.ErrIdentityNotFound) {
				t.Errorf("%v survived: %v", k, err)
			}
		}
		if got, err := s.Get(ctx, "github", "3"); err != nil || got.UserID != "u2" {
			t.Errorf("other user's identity: %+v, %v", got, err)
		}
		if err := s.DeleteAllForUser(ctx, "nobody"); err != nil {
			t.Errorf("unknown user: %v", err)
		}
	})

	t.Run("concurrent creates: exactly one wins", func(t *testing.T) {
		s := newStore(t)
		var wins, taken atomic.Int32
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				err := s.Create(ctx, identity("github", "42", fmt.Sprintf("u%d", i)))
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, goauth.ErrIdentityTaken):
					taken.Add(1)
				default:
					t.Errorf("Create: %v", err)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 || taken.Load() != 7 {
			t.Fatalf("wins = %d, taken = %d", wins.Load(), taken.Load())
		}
	})
}
