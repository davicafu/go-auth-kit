package goauth_test

import (
	"errors"
	"strings"
	"testing"

	goauth "github.com/davicafu/go-auth-kit"
)

const testCost = 4 // bcrypt minimum; keeps tests fast

func TestBcryptHasher_HashThenVerify(t *testing.T) {
	h, err := goauth.NewBcryptHasher(testCost)
	if err != nil {
		t.Fatalf("NewBcryptHasher: %v", err)
	}

	hash, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if hash == "correct horse battery staple" {
		t.Fatal("hash must not equal the plaintext")
	}

	ok, err := h.Verify(ctx, hash, "correct horse battery staple")
	if err != nil || !ok {
		t.Fatalf("Verify(correct) = %v, %v; want true, nil", ok, err)
	}
	ok, err = h.Verify(ctx, hash, "wrong password")
	if err != nil || ok {
		t.Fatalf("Verify(wrong) = %v, %v; want false, nil", ok, err)
	}
}

func TestBcryptHasher_RejectsPasswordsOver72Bytes(t *testing.T) {
	h, _ := goauth.NewBcryptHasher(testCost)

	if _, err := h.Hash(ctx, strings.Repeat("a", 72)); err != nil {
		t.Fatalf("72 bytes must be accepted, got %v", err)
	}
	_, err := h.Hash(ctx, strings.Repeat("a", 73))
	if !errors.Is(err, goauth.ErrPasswordTooLong) {
		t.Fatalf("73 bytes: got %v, want ErrPasswordTooLong", err)
	}
}

func TestBcryptHasher_VerifyDoesNotTruncate(t *testing.T) {
	h, _ := goauth.NewBcryptHasher(testCost)
	hash, _ := h.Hash(ctx, strings.Repeat("a", 72))

	ok, err := h.Verify(ctx, hash, strings.Repeat("a", 72)+"extra")
	if err != nil || ok {
		t.Fatalf("Verify(72 bytes + suffix) = %v, %v; want false, nil", ok, err)
	}
}

func TestBcryptHasher_NeedsRehashWhenCostChanges(t *testing.T) {
	low, _ := goauth.NewBcryptHasher(testCost)
	high, _ := goauth.NewBcryptHasher(testCost + 1)
	hash, _ := low.Hash(ctx, "password123")

	if low.NeedsRehash(hash) {
		t.Fatal("same cost must not need rehash")
	}
	if !high.NeedsRehash(hash) {
		t.Fatal("different cost must need rehash")
	}
	if !high.NeedsRehash("not-a-bcrypt-hash") {
		t.Fatal("unparseable hash must need rehash")
	}
}

func TestNewBcryptHasher_RejectsInvalidCost(t *testing.T) {
	for _, cost := range []int{3, 32} {
		if _, err := goauth.NewBcryptHasher(cost); !errors.Is(err, goauth.ErrInvalidConfig) {
			t.Errorf("cost %d: got %v, want ErrInvalidConfig", cost, err)
		}
	}
}
