package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestSessionStore runs the SessionStore contract. newStore must return an
// empty, isolated store for each call.
func TestSessionStore(t *testing.T, newStore func(t *testing.T) goauth.SessionStore) {
	t.Helper()
	ctx := context.Background()
	// Relative to the real clock, because stores may expire entries once
	// ExpiresAt has passed. Whole seconds survive every store's precision.
	now := time.Now().UTC().Truncate(time.Second)

	session := func(hash, userID string) goauth.Session {
		return goauth.Session{IDHash: hash, UserID: userID, CreatedAt: now,
			ExpiresAt: now.Add(time.Hour), LastSeenAt: now, UserAgent: "ua", IP: "192.0.2.1"}
	}

	t.Run("created session is found by hash", func(t *testing.T) {
		s := newStore(t)
		want := session("h1", "u1")
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		got, err := s.Get(ctx, "h1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !sameSession(got, want) {
			t.Fatalf("Get = %+v, want %+v", got, want)
		}
	})

	t.Run("unknown hash returns ErrTokenNotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Get(ctx, "missing"); !errors.Is(err, goauth.ErrTokenNotFound) {
			t.Fatalf("got %v, want ErrTokenNotFound", err)
		}
	})

	t.Run("duplicate hash returns an error and keeps the first session", func(t *testing.T) {
		s := newStore(t)
		first := session("h1", "u1")
		if err := s.Create(ctx, first); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := s.Create(ctx, session("h1", "u2")); err == nil {
			t.Fatal("second Create with the same hash succeeded")
		}
		got, _ := s.Get(ctx, "h1")
		if !sameSession(got, first) {
			t.Fatalf("first session changed: %+v", got)
		}
	})

	t.Run("Touch updates only LastSeenAt", func(t *testing.T) {
		s := newStore(t)
		want := session("h1", "u1")
		_ = s.Create(ctx, want)
		later := now.Add(10 * time.Minute)
		if err := s.Touch(ctx, "h1", later); err != nil {
			t.Fatalf("Touch: %v", err)
		}
		want.LastSeenAt = later
		got, _ := s.Get(ctx, "h1")
		if !sameSession(got, want) {
			t.Fatalf("after Touch = %+v, want %+v", got, want)
		}
	})

	t.Run("Touch of unknown hash returns ErrTokenNotFound", func(t *testing.T) {
		s := newStore(t)
		if err := s.Touch(ctx, "missing", now); !errors.Is(err, goauth.ErrTokenNotFound) {
			t.Fatalf("got %v, want ErrTokenNotFound", err)
		}
	})

	t.Run("Delete removes the session and is idempotent", func(t *testing.T) {
		s := newStore(t)
		_ = s.Create(ctx, session("h1", "u1"))
		if err := s.Delete(ctx, "h1"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := s.Get(ctx, "h1"); !errors.Is(err, goauth.ErrTokenNotFound) {
			t.Fatalf("Get after Delete: %v", err)
		}
		if err := s.Delete(ctx, "h1"); err != nil {
			t.Fatalf("second Delete: %v", err)
		}
	})

	t.Run("DeleteAllForUser removes only that user's sessions", func(t *testing.T) {
		s := newStore(t)
		_ = s.Create(ctx, session("a1", "alice"))
		_ = s.Create(ctx, session("a2", "alice"))
		_ = s.Create(ctx, session("b1", "bob"))
		if err := s.DeleteAllForUser(ctx, "alice"); err != nil {
			t.Fatalf("DeleteAllForUser: %v", err)
		}
		for _, h := range []string{"a1", "a2"} {
			if _, err := s.Get(ctx, h); !errors.Is(err, goauth.ErrTokenNotFound) {
				t.Errorf("session %s still present: %v", h, err)
			}
		}
		if _, err := s.Get(ctx, "b1"); err != nil {
			t.Fatalf("other user's session removed: %v", err)
		}
	})
}

func sameSession(a, b goauth.Session) bool {
	return a.IDHash == b.IDHash && a.UserID == b.UserID && a.UserAgent == b.UserAgent &&
		a.IP == b.IP && a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.LastSeenAt.Equal(b.LastSeenAt)
}
