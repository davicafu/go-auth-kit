package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
)

// TestPasskeyStore runs the PasskeyStore contract. newStore must return
// an empty, isolated store for each call.
func TestPasskeyStore(t *testing.T, newStore func(t *testing.T) goauth.PasskeyStore) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	passkey := func(id, userID string, created time.Time) goauth.Passkey {
		return goauth.Passkey{ID: []byte(id), UserID: userID, Data: []byte("data-" + id), CreatedAt: created}
	}
	create := func(t *testing.T, s goauth.PasskeyStore, p goauth.Passkey) {
		t.Helper()
		if err := s.Create(ctx, p); err != nil {
			t.Fatalf("Create(%s): %v", p.ID, err)
		}
	}
	list := func(t *testing.T, s goauth.PasskeyStore, userID string) []goauth.Passkey {
		t.Helper()
		got, err := s.ListForUser(ctx, userID)
		if err != nil {
			t.Fatalf("ListForUser(%s): %v", userID, err)
		}
		return got
	}
	ids := func(ps []goauth.Passkey) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = string(p.ID)
		}
		return out
	}
	same := func(a, b goauth.Passkey) bool {
		return bytes.Equal(a.ID, b.ID) && a.UserID == b.UserID && bytes.Equal(a.Data, b.Data) &&
			a.CreatedAt.Equal(b.CreatedAt) && a.LastUsedAt.Equal(b.LastUsedAt)
	}

	t.Run("a created passkey is listed for its user", func(t *testing.T) {
		s := newStore(t)
		want := passkey("k1", "u1", now)
		want.ID = []byte{0, 0xff, 'k'}
		create(t, s, want)
		got := list(t, s, "u1")
		if len(got) != 1 || !same(got[0], want) {
			t.Fatalf("ListForUser = %+v, want [%+v]", got, want)
		}
		if !got[0].LastUsedAt.IsZero() {
			t.Fatalf("LastUsedAt = %v, want zero", got[0].LastUsedAt)
		}
	})

	t.Run("ListForUser is per user, oldest first, and empty for an unknown user", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k2", "u1", now.Add(time.Minute)))
		create(t, s, passkey("k1", "u1", now))
		create(t, s, passkey("k3", "u2", now))
		if got := ids(list(t, s, "u1")); fmt.Sprint(got) != "[k1 k2]" {
			t.Fatalf("u1 = %v, want [k1 k2]", got)
		}
		if got := list(t, s, "nobody"); len(got) != 0 {
			t.Fatalf("unknown user = %v, want none", ids(got))
		}
	})

	t.Run("a duplicate ID is rejected and the first kept", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k1", "u1", now))
		if err := s.Create(ctx, passkey("k1", "u2", now)); !errors.Is(err, goauth.ErrPasskeyExists) {
			t.Fatalf("duplicate: got %v, want ErrPasskeyExists", err)
		}
		if got := list(t, s, "u2"); len(got) != 0 {
			t.Fatalf("u2 = %v, want none", ids(got))
		}
		if got := list(t, s, "u1"); len(got) != 1 {
			t.Fatalf("u1 = %v, want [k1]", ids(got))
		}
	})

	t.Run("Update stores data and last use", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k1", "u1", now))
		want := passkey("k1", "u1", now)
		want.Data = []byte("counter 7")
		want.LastUsedAt = now.Add(time.Hour)
		if err := s.Update(ctx, want, []byte("data-k1")); err != nil {
			t.Fatalf("Update: %v", err)
		}
		if got := list(t, s, "u1"); len(got) != 1 || !same(got[0], want) {
			t.Fatalf("after Update = %+v, want [%+v]", got, want)
		}
	})

	t.Run("Update of a missing or another user's passkey is not found", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k1", "u1", now))
		for _, p := range []goauth.Passkey{passkey("nope", "u1", now), passkey("k1", "u2", now)} {
			p.Data = []byte("changed")
			if err := s.Update(ctx, p, []byte("data-k1")); !errors.Is(err, goauth.ErrPasskeyNotFound) {
				t.Fatalf("Update(%s, %s): got %v, want ErrPasskeyNotFound", p.ID, p.UserID, err)
			}
		}
		if got := list(t, s, "u1"); len(got) != 1 || string(got[0].Data) != "data-k1" {
			t.Fatalf("u1 = %+v, want unchanged", got)
		}
	})

	t.Run("Update with stale previous data changes nothing", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k1", "u1", now))
		p := passkey("k1", "u1", now)
		p.Data = []byte("counter 7")
		if err := s.Update(ctx, p, []byte("counter 6")); !errors.Is(err, goauth.ErrPasskeyNotFound) {
			t.Fatalf("got %v, want ErrPasskeyNotFound", err)
		}
		if got := list(t, s, "u1"); len(got) != 1 || string(got[0].Data) != "data-k1" {
			t.Fatalf("u1 = %+v, want unchanged", got)
		}
	})

	t.Run("concurrent updates from the same data: exactly one wins", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k1", "u1", now))
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				p := passkey("k1", "u1", now)
				p.Data = []byte(fmt.Sprintf("counter %d", i))
				switch err := s.Update(ctx, p, []byte("data-k1")); {
				case err == nil:
					wins.Add(1)
				case !errors.Is(err, goauth.ErrPasskeyNotFound):
					t.Errorf("Update: %v", err)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("wins = %d, want 1", wins.Load())
		}
	})

	t.Run("Delete removes only the user's own passkey", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k1", "u1", now))
		create(t, s, passkey("k2", "u1", now.Add(time.Minute)))
		if err := s.Delete(ctx, "u2", []byte("k1")); !errors.Is(err, goauth.ErrPasskeyNotFound) {
			t.Fatalf("another user's: got %v, want ErrPasskeyNotFound", err)
		}
		if err := s.Delete(ctx, "u1", []byte("k1")); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if err := s.Delete(ctx, "u1", []byte("k1")); !errors.Is(err, goauth.ErrPasskeyNotFound) {
			t.Fatalf("second Delete: got %v, want ErrPasskeyNotFound", err)
		}
		if got := ids(list(t, s, "u1")); fmt.Sprint(got) != "[k2]" {
			t.Fatalf("u1 = %v, want [k2]", got)
		}
	})

	t.Run("DeleteAllForUser removes only that user's passkeys", func(t *testing.T) {
		s := newStore(t)
		create(t, s, passkey("k1", "u1", now))
		create(t, s, passkey("k2", "u1", now))
		create(t, s, passkey("k3", "u2", now))
		if err := s.DeleteAllForUser(ctx, "u1"); err != nil {
			t.Fatalf("DeleteAllForUser: %v", err)
		}
		if got := list(t, s, "u1"); len(got) != 0 {
			t.Fatalf("u1 = %v, want none", ids(got))
		}
		if got := ids(list(t, s, "u2")); fmt.Sprint(got) != "[k3]" {
			t.Fatalf("u2 = %v, want [k3]", got)
		}
		if err := s.DeleteAllForUser(ctx, "nobody"); err != nil {
			t.Fatalf("unknown user: %v", err)
		}
	})

	t.Run("concurrent creates of one ID: exactly one wins", func(t *testing.T) {
		s := newStore(t)
		var wins, exists atomic.Int32
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				err := s.Create(ctx, passkey("k1", fmt.Sprintf("u%d", i), now))
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, goauth.ErrPasskeyExists):
					exists.Add(1)
				default:
					t.Errorf("Create: %v", err)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 || exists.Load() != 7 {
			t.Fatalf("wins = %d, exists = %d", wins.Load(), exists.Load())
		}
	})
}
