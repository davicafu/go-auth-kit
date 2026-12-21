package storetest

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestOneTimeTokenStore runs the OneTimeTokenStore contract. newStore must
// return an empty, isolated store for each call.
func TestOneTimeTokenStore(t *testing.T, newStore func(t *testing.T) goauth.OneTimeTokenStore) {
	t.Helper()
	ctx := context.Background()
	// Relative to the real clock, because stores may expire entries once
	// ExpiresAt has passed. Whole seconds survive every store's precision.
	now := time.Now().UTC().Truncate(time.Second)

	token := func(hash, purpose, userID string) goauth.OneTimeToken {
		return goauth.OneTimeToken{IDHash: hash, Purpose: purpose, UserID: userID,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	}
	create := func(t *testing.T, s goauth.OneTimeTokenStore, tok goauth.OneTimeToken) {
		t.Helper()
		if err := s.Create(ctx, tok); err != nil {
			t.Fatalf("Create(%s): %v", tok.IDHash, err)
		}
	}
	wantNotFound := func(t *testing.T, s goauth.OneTimeTokenStore, hash, purpose string, at time.Time) {
		t.Helper()
		if _, err := s.Consume(ctx, hash, purpose, at); !errors.Is(err, goauth.ErrTokenNotFound) {
			t.Fatalf("Consume(%s, %s): got %v, want ErrTokenNotFound", hash, purpose, err)
		}
	}

	t.Run("a token is consumed once", func(t *testing.T) {
		s := newStore(t)
		want := token("h1", "reset", "u1")
		want.Data = []byte{0, 1, 0xff, '{', '"'}
		create(t, s, want)
		got, err := s.Consume(ctx, "h1", "reset", now)
		if err != nil {
			t.Fatalf("Consume: %v", err)
		}
		if got.IDHash != want.IDHash || got.Purpose != want.Purpose || got.UserID != want.UserID ||
			!got.CreatedAt.Equal(want.CreatedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) ||
			!bytes.Equal(got.Data, want.Data) {
			t.Fatalf("Consume = %+v, want %+v", got, want)
		}
		wantNotFound(t, s, "h1", "reset", now)
	})

	t.Run("a token without data has none", func(t *testing.T) {
		s := newStore(t)
		create(t, s, token("h1", "reset", "u1"))
		got, err := s.Consume(ctx, "h1", "reset", now)
		if err != nil {
			t.Fatalf("Consume: %v", err)
		}
		if len(got.Data) != 0 {
			t.Fatalf("Data = %q, want empty", got.Data)
		}
	})

	t.Run("missing token", func(t *testing.T) {
		wantNotFound(t, newStore(t), "nope", "reset", now)
	})

	t.Run("wrong purpose neither matches nor uses up the token", func(t *testing.T) {
		s := newStore(t)
		create(t, s, token("h1", "reset", "u1"))
		wantNotFound(t, s, "h1", "magic", now)
		if _, err := s.Consume(ctx, "h1", "reset", now); err != nil {
			t.Fatalf("Consume with the right purpose: %v", err)
		}
	})

	t.Run("expired token is not found", func(t *testing.T) {
		s := newStore(t)
		create(t, s, token("h1", "reset", "u1"))
		wantNotFound(t, s, "h1", "reset", now.Add(time.Hour))
	})

	t.Run("duplicate hash is rejected", func(t *testing.T) {
		s := newStore(t)
		create(t, s, token("h1", "reset", "u1"))
		if err := s.Create(ctx, token("h1", "reset", "u2")); err == nil {
			t.Fatal("second Create with the same hash succeeded")
		}
		got, err := s.Consume(ctx, "h1", "reset", now)
		if err != nil || got.UserID != "u1" {
			t.Fatalf("Consume = %+v, %v; want the first token", got, err)
		}
	})

	t.Run("DeleteAllForUser removes only that user's tokens of that purpose", func(t *testing.T) {
		s := newStore(t)
		create(t, s, token("a1", "reset", "u1"))
		create(t, s, token("a2", "reset", "u1"))
		create(t, s, token("m1", "magic", "u1"))
		create(t, s, token("b1", "reset", "u2"))
		if err := s.DeleteAllForUser(ctx, "u1", "reset"); err != nil {
			t.Fatalf("DeleteAllForUser: %v", err)
		}
		wantNotFound(t, s, "a1", "reset", now)
		wantNotFound(t, s, "a2", "reset", now)
		for _, k := range [][2]string{{"m1", "magic"}, {"b1", "reset"}} {
			if _, err := s.Consume(ctx, k[0], k[1], now); err != nil {
				t.Fatalf("Consume(%s): %v", k[0], err)
			}
		}
		if err := s.DeleteAllForUser(ctx, "nobody", "reset"); err != nil {
			t.Fatalf("DeleteAllForUser of an unknown user: %v", err)
		}
	})

	t.Run("concurrent consumes succeed once", func(t *testing.T) {
		s := newStore(t)
		create(t, s, token("h1", "reset", "u1"))
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				_, err := s.Consume(ctx, "h1", "reset", now)
				switch {
				case err == nil:
					wins.Add(1)
				case !errors.Is(err, goauth.ErrTokenNotFound):
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n := wins.Load(); n != 1 {
			t.Fatalf("%d consumes succeeded, want 1", n)
		}
	})
}
