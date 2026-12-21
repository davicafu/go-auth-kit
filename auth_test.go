package goauth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/memory"
)

var ctx = context.Background()

func newAuth(t *testing.T, users goauth.UserStore, mutate ...func(*goauth.Config)) *goauth.Auth {
	t.Helper()
	cfg := cookieConfig(users, memory.NewSessionStore())
	for _, m := range mutate {
		m(&cfg)
	}
	a, err := goauth.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

// --- New ---

func TestNew_RejectsInvalidConfig(t *testing.T) {
	hasher, _ := goauth.NewBcryptHasher(testCost)
	cases := map[string]goauth.Config{
		"missing user store": {Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore()},
		"bcrypt cost too low": {Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore(), Users: memory.NewUserStore(),
			Password: goauth.PasswordConfig{BcryptCost: 3}},
		"min length above bcrypt limit with default hasher": {Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore(), Users: memory.NewUserStore(),
			Password: goauth.PasswordConfig{MinLength: 73}},
		"negative min length": {Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore(), Users: memory.NewUserStore(),
			Password: goauth.PasswordConfig{MinLength: -1}},
		"hasher and bcrypt cost both set": {Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore(), Users: memory.NewUserStore(), Hasher: hasher,
			Password: goauth.PasswordConfig{BcryptCost: testCost}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := goauth.New(cfg); !errors.Is(err, goauth.ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestNew_SecureDefaults(t *testing.T) {
	users := memory.NewUserStore()
	a, err := goauth.New(goauth.Config{Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore(), Users: users})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := a.Register(ctx, "ada@example.com", "1234567"); !errors.Is(err, goauth.ErrPasswordTooShort) {
		t.Fatalf("7-char password: got %v, want ErrPasswordTooShort (default minimum 8)", err)
	}
	if _, err := a.Register(ctx, "ada@example.com", "12345678"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	u, _ := users.GetByEmail(ctx, "ada@example.com")
	if cost, _ := bcrypt.Cost([]byte(u.PasswordHash)); cost != goauth.DefaultBcryptCost {
		t.Fatalf("default bcrypt cost = %d, want %d", cost, goauth.DefaultBcryptCost)
	}
}

// --- Register ---

func TestRegister_ThenLogin(t *testing.T) {
	a := newAuth(t, memory.NewUserStore())

	reg, err := a.Register(ctx, "  Ada@Example.COM ", "correct horse")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if reg.UserID == "" || reg.Email != "ada@example.com" {
		t.Fatalf("Register identity = %+v, want non-empty ID and normalized email", reg)
	}

	got, err := a.Login(ctx, "ADA@example.com", "correct horse")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if got.UserID != reg.UserID || got.Email != reg.Email || len(got.Roles) != 0 {
		t.Fatalf("Login identity = %+v, want %+v", got, reg)
	}
}

func TestRegister_AssignsDistinctIDs(t *testing.T) {
	a := newAuth(t, memory.NewUserStore())
	x, _ := a.Register(ctx, "a@example.com", "password1")
	y, _ := a.Register(ctx, "b@example.com", "password1")
	if x.UserID == y.UserID {
		t.Fatalf("both users got ID %q", x.UserID)
	}
}

func TestRegister_RejectsInvalidEmail(t *testing.T) {
	a := newAuth(t, memory.NewUserStore())
	for _, email := range []string{"", "not-an-email", "Ada <ada@example.com>", "ada@"} {
		if _, err := a.Register(ctx, email, "password1"); !errors.Is(err, goauth.ErrInvalidEmail) {
			t.Errorf("email %q: got %v, want ErrInvalidEmail", email, err)
		}
	}
}

func TestRegister_RejectsDuplicateEmailIgnoringCase(t *testing.T) {
	a := newAuth(t, memory.NewUserStore())
	if _, err := a.Register(ctx, "ada@example.com", "password1"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := a.Register(ctx, "ADA@example.com", "password2"); !errors.Is(err, goauth.ErrEmailTaken) {
		t.Fatalf("got %v, want ErrEmailTaken", err)
	}
	if _, err := a.Login(ctx, "ada@example.com", "password1"); err != nil {
		t.Fatalf("original password must still work: %v", err)
	}
}

func TestRegister_PasswordLength(t *testing.T) {
	a := newAuth(t, memory.NewUserStore())

	// Minimum counts characters, not bytes: 7 runes, 14 bytes.
	if _, err := a.Register(ctx, "a@example.com", "ñññññññ"); !errors.Is(err, goauth.ErrPasswordTooShort) {
		t.Errorf("7 multibyte chars: got %v, want ErrPasswordTooShort", err)
	}
	if _, err := a.Register(ctx, "b@example.com", strings.Repeat("a", 73)); !errors.Is(err, goauth.ErrPasswordTooLong) {
		t.Errorf("73 bytes: got %v, want ErrPasswordTooLong", err)
	}
	if _, err := a.Register(ctx, "c@example.com", strings.Repeat("a", 72)); err != nil {
		t.Errorf("72 bytes: got %v, want nil", err)
	}
}

func TestRegister_PolicyCheckRejectsPassword(t *testing.T) {
	breached := errors.New("password found in breach corpus")
	users := memory.NewUserStore()
	a := newAuth(t, users, func(c *goauth.Config) {
		c.Password.Check = func(_ context.Context, pw string) error {
			if pw == "password123" {
				return breached
			}
			return nil
		}
	})

	_, err := a.Register(ctx, "ada@example.com", "password123")
	if !errors.Is(err, goauth.ErrPasswordRejected) || !errors.Is(err, breached) {
		t.Fatalf("got %v, want ErrPasswordRejected wrapping the policy error", err)
	}
	if _, err := users.GetByEmail(ctx, "ada@example.com"); !errors.Is(err, goauth.ErrUserNotFound) {
		t.Fatalf("rejected registration must not store a user, got %v", err)
	}
}

// --- Login ---

func TestLogin_FailuresAreIndistinguishable(t *testing.T) {
	users := memory.NewUserStore()
	a := newAuth(t, users)
	if _, err := a.Register(ctx, "ada@example.com", "correct horse"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	hasher, _ := goauth.NewBcryptHasher(testCost)
	disabledHash, _ := hasher.Hash(ctx, "correct horse")
	now := time.Now()
	_ = users.Create(ctx, goauth.User{ID: "disabled", Email: "off@example.com",
		PasswordHash: disabledHash, CreatedAt: now, UpdatedAt: now, DisabledAt: now})

	cases := map[string][2]string{
		"wrong password":   {"ada@example.com", "wrong horse"},
		"unknown email":    {"nobody@example.com", "correct horse"},
		"disabled account": {"off@example.com", "correct horse"},
		"over 72 bytes":    {"ada@example.com", strings.Repeat("a", 73)},
		"invalid email":    {"not-an-email", "correct horse"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			id, err := a.Login(ctx, c[0], c[1])
			// Identity comparison on purpose: Login promises exactly this error, not a wrapped one.
			if err != goauth.ErrInvalidCredentials { //nolint:errorlint // contract requires the unwrapped sentinel
				t.Fatalf("got %v, want exactly ErrInvalidCredentials", err)
			}
			if id.UserID != "" || id.Email != "" || id.Roles != nil {
				t.Fatalf("got identity %+v on failure", id)
			}
		})
	}
}

// countingHasher records Verify calls so tests can observe that unknown
// users still pay for a hash comparison.
type countingHasher struct {
	goauth.PasswordHasher
	verifies int
}

func (h *countingHasher) Verify(ctx context.Context, hash, pw string) (bool, error) {
	h.verifies++
	return h.PasswordHasher.Verify(ctx, hash, pw)
}

func TestLogin_UnknownEmailStillComparesAHash(t *testing.T) {
	inner, _ := goauth.NewBcryptHasher(testCost)
	h := &countingHasher{PasswordHasher: inner}
	a, err := goauth.New(goauth.Config{Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore(), Users: memory.NewUserStore(), Hasher: h})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, _ = a.Login(ctx, "nobody@example.com", "whatever1")
	if h.verifies != 1 {
		t.Fatalf("Verify called %d times for unknown email, want 1", h.verifies)
	}
}

func TestLogin_RehashesWhenCostChanges(t *testing.T) {
	users := memory.NewUserStore()
	old := newAuth(t, users)
	if _, err := old.Register(ctx, "ada@example.com", "correct horse"); err != nil {
		t.Fatalf("Register: %v", err)
	}

	upgraded := newAuth(t, users, func(c *goauth.Config) { c.Password.BcryptCost = testCost + 1 })
	if _, err := upgraded.Login(ctx, "ada@example.com", "correct horse"); err != nil {
		t.Fatalf("Login: %v", err)
	}

	u, _ := users.GetByEmail(ctx, "ada@example.com")
	if cost, _ := bcrypt.Cost([]byte(u.PasswordHash)); cost != testCost+1 {
		t.Fatalf("stored cost after login = %d, want %d", cost, testCost+1)
	}
	if _, err := upgraded.Login(ctx, "ada@example.com", "correct horse"); err != nil {
		t.Fatalf("Login with rehashed password: %v", err)
	}
}

// failingStore simulates an unavailable backend.
type failingStore struct{ goauth.UserStore }

var errBackend = errors.New("backend down")

func (failingStore) GetByEmail(context.Context, string) (goauth.User, error) {
	return goauth.User{}, errBackend
}

func TestLogin_StoreFailureIsNotReportedAsBadCredentials(t *testing.T) {
	a := newAuth(t, failingStore{})
	_, err := a.Login(ctx, "ada@example.com", "correct horse")
	if !errors.Is(err, errBackend) || errors.Is(err, goauth.ErrInvalidCredentials) {
		t.Fatalf("got %v, want wrapped backend error", err)
	}
}

func TestLogin_UnusableStoredHashIsInvalidCredentials(t *testing.T) {
	users := memory.NewUserStore()
	a := newAuth(t, users)
	now := time.Now()
	// For example an OAuth-only account (no password) or a corrupted row.
	_ = users.Create(ctx, goauth.User{ID: "nopw", Email: "oauth@example.com", CreatedAt: now, UpdatedAt: now})

	_, err := a.Login(ctx, "oauth@example.com", "anything1")
	if err != goauth.ErrInvalidCredentials { //nolint:errorlint // contract requires the unwrapped sentinel
		t.Fatalf("got %v, want exactly ErrInvalidCredentials", err)
	}
}

// plainHasher is a test hasher without bcrypt's 72-byte limit.
type plainHasher struct{}

func (plainHasher) Hash(_ context.Context, pw string) (string, error) { return "plain:" + pw, nil }
func (plainHasher) Verify(_ context.Context, hash, pw string) (bool, error) {
	return hash == "plain:"+pw, nil
}
func (plainHasher) NeedsRehash(string) bool { return false }

func TestRegister_ByteLimitBelongsToTheHasher(t *testing.T) {
	a, err := goauth.New(goauth.Config{Strategy: goauth.StrategyCookie, Sessions: memory.NewSessionStore(), Users: memory.NewUserStore(), Hasher: plainHasher{},
		Password: goauth.PasswordConfig{MinLength: 80}})
	if err != nil {
		t.Fatalf("New with custom hasher and MinLength 80: %v", err)
	}
	long := strings.Repeat("a", 100)
	if _, err := a.Register(ctx, "ada@example.com", long); err != nil {
		t.Fatalf("100-byte password with custom hasher: %v", err)
	}
	if _, err := a.Login(ctx, "ada@example.com", long); err != nil {
		t.Fatalf("Login: %v", err)
	}
}

func TestLogin_PasswordIsUnicodeNormalized(t *testing.T) {
	a := newAuth(t, memory.NewUserStore())
	decomposed := "contraseña1" // n + combining tilde (e.g. macOS input)
	composed := "contraseña1"    // precomposed ñ (e.g. Windows input)

	if _, err := a.Register(ctx, "ada@example.com", decomposed); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := a.Login(ctx, "ada@example.com", composed); err != nil {
		t.Fatalf("Login with the composed form of the same password: %v", err)
	}
}

func TestRegister_MinLengthCountsNormalizedCharacters(t *testing.T) {
	a := newAuth(t, memory.NewUserStore())
	// 7 characters after NFKC, 8 code points before (n + combining tilde).
	if _, err := a.Register(ctx, "ada@example.com", "abcdefn\u0303"); !errors.Is(err, goauth.ErrPasswordTooShort) {
		t.Fatalf("got %v, want ErrPasswordTooShort", err)
	}
}
