// Package storetest holds contract test suites that every store
// implementation must pass, so memory, Postgres and Redis adapters behave
// the same way behind the goauth ports.
package storetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestUserStore runs the UserStore contract. newStore must return an
// empty, isolated store for each call.
func TestUserStore(t *testing.T, newStore func(t *testing.T) goauth.UserStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	user := func(id, email string) goauth.User {
		return goauth.User{ID: id, Email: email, PasswordHash: "hash-" + id, CreatedAt: now, UpdatedAt: now}
	}

	t.Run("created user is found by email", func(t *testing.T) {
		s := newStore(t)
		want := user("u1", "ada@example.com")
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		got, err := s.GetByEmail(ctx, "ada@example.com")
		if err != nil {
			t.Fatalf("GetByEmail: %v", err)
		}
		if !sameUser(got, want) {
			t.Fatalf("GetByEmail = %+v, want %+v", got, want)
		}
	})

	t.Run("created user is found by ID", func(t *testing.T) {
		s := newStore(t)
		want := user("u1", "ada@example.com")
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		got, err := s.GetByID(ctx, "u1")
		if err != nil {
			t.Fatalf("GetByID: %v", err)
		}
		if !sameUser(got, want) {
			t.Fatalf("GetByID = %+v, want %+v", got, want)
		}
	})

	t.Run("unknown ID returns ErrUserNotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.GetByID(ctx, "missing"); !errors.Is(err, goauth.ErrUserNotFound) {
			t.Fatalf("got %v, want ErrUserNotFound", err)
		}
	})

	t.Run("unknown email returns ErrUserNotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.GetByEmail(ctx, "nobody@example.com"); !errors.Is(err, goauth.ErrUserNotFound) {
			t.Fatalf("got %v, want ErrUserNotFound", err)
		}
	})

	t.Run("duplicate email returns ErrEmailTaken and keeps the first user", func(t *testing.T) {
		s := newStore(t)
		first := user("u1", "ada@example.com")
		if err := s.Create(ctx, first); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := s.Create(ctx, user("u2", "ada@example.com")); !errors.Is(err, goauth.ErrEmailTaken) {
			t.Fatalf("second Create: got %v, want ErrEmailTaken", err)
		}
		got, _ := s.GetByEmail(ctx, "ada@example.com")
		if got.ID != first.ID {
			t.Fatalf("stored user ID = %q, want %q", got.ID, first.ID)
		}
	})

	t.Run("concurrent creates with the same email: exactly one succeeds", func(t *testing.T) {
		s := newStore(t)
		const n = 16
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = s.Create(ctx, user(fmt.Sprintf("u%d", i), "race@example.com"))
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, goauth.ErrEmailTaken):
				t.Fatalf("unexpected error: %v", err)
			}
		}
		if ok != 1 {
			t.Fatalf("%d creates succeeded, want 1", ok)
		}
	})

	t.Run("disabled user round-trips DisabledAt", func(t *testing.T) {
		s := newStore(t)
		want := user("u1", "off@example.com")
		want.DisabledAt = now.Add(time.Minute)
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		got, _ := s.GetByEmail(ctx, "off@example.com")
		if !sameUser(got, want) || !got.Disabled() {
			t.Fatalf("GetByEmail = %+v, want %+v", got, want)
		}
	})

	t.Run("duplicate ID returns an error and keeps the first user", func(t *testing.T) {
		s := newStore(t)
		first := user("u1", "ada@example.com")
		if err := s.Create(ctx, first); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := s.Create(ctx, user("u1", "bob@example.com")); err == nil {
			t.Fatal("second Create with the same ID succeeded")
		}
		got, _ := s.GetByEmail(ctx, "ada@example.com")
		if !sameUser(got, first) {
			t.Fatalf("first user changed: %+v", got)
		}
		if _, err := s.GetByEmail(ctx, "bob@example.com"); !errors.Is(err, goauth.ErrUserNotFound) {
			t.Fatalf("rejected user is visible: %v", err)
		}
	})

	t.Run("UpdatePasswordHash replaces only hash and UpdatedAt", func(t *testing.T) {
		s := newStore(t)
		want := user("u1", "ada@example.com")
		want.DisabledAt = now.Add(time.Minute)
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		later := now.Add(time.Hour)
		if err := s.UpdatePasswordHash(ctx, "u1", want.PasswordHash, "new-hash", later); err != nil {
			t.Fatalf("UpdatePasswordHash: %v", err)
		}
		want.PasswordHash, want.UpdatedAt = "new-hash", later
		got, _ := s.GetByEmail(ctx, "ada@example.com")
		if !sameUser(got, want) {
			t.Fatalf("after update = %+v, want %+v", got, want)
		}
	})

	t.Run("UpdatePasswordHash with a stale old hash returns ErrPasswordHashChanged", func(t *testing.T) {
		s := newStore(t)
		want := user("u1", "ada@example.com")
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		err := s.UpdatePasswordHash(ctx, "u1", "stale-hash", "new-hash", now.Add(time.Hour))
		if !errors.Is(err, goauth.ErrPasswordHashChanged) {
			t.Fatalf("got %v, want ErrPasswordHashChanged", err)
		}
		got, _ := s.GetByEmail(ctx, "ada@example.com")
		if !sameUser(got, want) {
			t.Fatalf("user changed after rejected update: %+v", got)
		}
	})

	t.Run("UpdatePasswordHash of unknown ID returns ErrUserNotFound", func(t *testing.T) {
		s := newStore(t)
		err := s.UpdatePasswordHash(ctx, "missing", "old", "new", now)
		if !errors.Is(err, goauth.ErrUserNotFound) {
			t.Fatalf("got %v, want ErrUserNotFound", err)
		}
	})
}

func sameUser(a, b goauth.User) bool {
	return a.ID == b.ID && a.Email == b.Email && a.PasswordHash == b.PasswordHash &&
		a.CreatedAt.Equal(b.CreatedAt) && a.UpdatedAt.Equal(b.UpdatedAt) &&
		a.DisabledAt.Equal(b.DisabledAt)
}
