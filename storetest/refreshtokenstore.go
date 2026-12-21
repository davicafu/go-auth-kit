package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestRefreshTokenStore runs the RefreshTokenStore contract. newStore must
// return an empty, isolated store for each call.
func TestRefreshTokenStore(t *testing.T, newStore func(t *testing.T) goauth.RefreshTokenStore) {
	t.Helper()
	ctx := context.Background()
	// Relative to the real clock, because stores may expire entries once
	// ExpiresAt has passed. Whole seconds survive every store's precision.
	now := time.Now().UTC().Truncate(time.Second)

	token := func(hash, userID string) goauth.RefreshToken {
		return goauth.RefreshToken{IDHash: hash, UserID: userID, CreatedAt: now,
			ExpiresAt: now.Add(24 * time.Hour), UserAgent: "ua", IP: "192.0.2.1"}
	}

	t.Run("created token is found by hash", func(t *testing.T) {
		s := newStore(t)
		want := token("h1", "u1")
		if err := s.Create(ctx, want); err != nil {
			t.Fatalf("Create: %v", err)
		}
		got, err := s.Get(ctx, "h1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !sameToken(got, want) {
			t.Fatalf("Get = %+v, want %+v", got, want)
		}
	})

	t.Run("unknown hash returns ErrTokenNotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Get(ctx, "missing"); !errors.Is(err, goauth.ErrTokenNotFound) {
			t.Fatalf("got %v, want ErrTokenNotFound", err)
		}
	})

	t.Run("duplicate hash returns an error and keeps the first token", func(t *testing.T) {
		s := newStore(t)
		first := token("h1", "u1")
		_ = s.Create(ctx, first)
		if err := s.Create(ctx, token("h1", "u2")); err == nil {
			t.Fatal("second Create with the same hash succeeded")
		}
		got, _ := s.Get(ctx, "h1")
		if !sameToken(got, first) {
			t.Fatalf("first token changed: %+v", got)
		}
	})

	t.Run("Revoke sets RevokedAt once and is idempotent", func(t *testing.T) {
		s := newStore(t)
		want := token("h1", "u1")
		_ = s.Create(ctx, want)
		first := now.Add(time.Minute)
		if err := s.Revoke(ctx, "h1", first); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if err := s.Revoke(ctx, "h1", first.Add(time.Hour)); err != nil {
			t.Fatalf("second Revoke: %v", err)
		}
		want.RevokedAt = first
		got, _ := s.Get(ctx, "h1")
		if !sameToken(got, want) || !got.Revoked() {
			t.Fatalf("after Revoke = %+v, want %+v", got, want)
		}
	})

	t.Run("Revoke of unknown hash is not an error", func(t *testing.T) {
		s := newStore(t)
		if err := s.Revoke(ctx, "missing", now); err != nil {
			t.Fatalf("got %v, want nil", err)
		}
	})

	t.Run("RevokeAllForUser revokes only that user's active tokens", func(t *testing.T) {
		s := newStore(t)
		_ = s.Create(ctx, token("a1", "alice"))
		_ = s.Create(ctx, token("a2", "alice"))
		_ = s.Create(ctx, token("b1", "bob"))
		earlier := now.Add(time.Minute)
		_ = s.Revoke(ctx, "a2", earlier)

		at := now.Add(time.Hour)
		if err := s.RevokeAllForUser(ctx, "alice", at); err != nil {
			t.Fatalf("RevokeAllForUser: %v", err)
		}
		if got, _ := s.Get(ctx, "a1"); !got.RevokedAt.Equal(at) {
			t.Errorf("a1 RevokedAt = %v, want %v", got.RevokedAt, at)
		}
		if got, _ := s.Get(ctx, "a2"); !got.RevokedAt.Equal(earlier) {
			t.Errorf("already revoked a2 RevokedAt = %v, want unchanged %v", got.RevokedAt, earlier)
		}
		if got, _ := s.Get(ctx, "b1"); got.Revoked() {
			t.Errorf("other user's token revoked")
		}
	})
}

func sameToken(a, b goauth.RefreshToken) bool {
	return a.IDHash == b.IDHash && a.UserID == b.UserID && a.UserAgent == b.UserAgent &&
		a.IP == b.IP && a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.RevokedAt.Equal(b.RevokedAt)
}
