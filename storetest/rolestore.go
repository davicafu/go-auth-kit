package storetest

import (
	"context"
	"slices"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestRoleStore runs the RoleStore contract. newStore must return an empty,
// isolated store for each call.
func TestRoleStore(t *testing.T, newStore func(t *testing.T) goauth.RoleStore) {
	t.Helper()
	ctx := context.Background()

	roles := func(t *testing.T, s goauth.RoleStore, userID string) []string {
		t.Helper()
		got, err := s.Roles(ctx, userID)
		if err != nil {
			t.Fatalf("Roles(%q): %v", userID, err)
		}
		slices.Sort(got)
		return got
	}

	t.Run("user without roles has none", func(t *testing.T) {
		s := newStore(t)
		if got := roles(t, s, "u1"); len(got) != 0 {
			t.Fatalf("Roles = %v, want none", got)
		}
	})

	t.Run("assigned roles are returned", func(t *testing.T) {
		s := newStore(t)
		for _, r := range []string{"editor", "admin"} {
			if err := s.Assign(ctx, "u1", r); err != nil {
				t.Fatalf("Assign(%q): %v", r, err)
			}
		}
		if got, want := roles(t, s, "u1"), []string{"admin", "editor"}; !slices.Equal(got, want) {
			t.Fatalf("Roles = %v, want %v", got, want)
		}
	})

	t.Run("Assign is idempotent", func(t *testing.T) {
		s := newStore(t)
		for range 2 {
			if err := s.Assign(ctx, "u1", "admin"); err != nil {
				t.Fatalf("Assign: %v", err)
			}
		}
		if got, want := roles(t, s, "u1"), []string{"admin"}; !slices.Equal(got, want) {
			t.Fatalf("Roles = %v, want %v", got, want)
		}
	})

	t.Run("Unassign removes only that role and is idempotent", func(t *testing.T) {
		s := newStore(t)
		_ = s.Assign(ctx, "u1", "admin")
		_ = s.Assign(ctx, "u1", "editor")
		for range 2 {
			if err := s.Unassign(ctx, "u1", "admin"); err != nil {
				t.Fatalf("Unassign: %v", err)
			}
		}
		if got, want := roles(t, s, "u1"), []string{"editor"}; !slices.Equal(got, want) {
			t.Fatalf("Roles = %v, want %v", got, want)
		}
	})

	t.Run("Unassign of a role the user lacks is not an error", func(t *testing.T) {
		s := newStore(t)
		if err := s.Unassign(ctx, "nobody", "admin"); err != nil {
			t.Fatalf("got %v, want nil", err)
		}
	})

	t.Run("roles are per user", func(t *testing.T) {
		s := newStore(t)
		_ = s.Assign(ctx, "alice", "admin")
		_ = s.Assign(ctx, "bob", "viewer")
		if got, want := roles(t, s, "alice"), []string{"admin"}; !slices.Equal(got, want) {
			t.Fatalf("alice Roles = %v, want %v", got, want)
		}
		if got, want := roles(t, s, "bob"), []string{"viewer"}; !slices.Equal(got, want) {
			t.Fatalf("bob Roles = %v, want %v", got, want)
		}
	})

	t.Run("returned slice does not alias the store", func(t *testing.T) {
		s := newStore(t)
		_ = s.Assign(ctx, "u1", "admin")
		got, _ := s.Roles(ctx, "u1")
		got[0] = "mutated"
		if again := roles(t, s, "u1"); !slices.Equal(again, []string{"admin"}) {
			t.Fatalf("store changed through returned slice: %v", again)
		}
	})
}
