package postgres_test

import (
	"context"
	"testing"
	"time"

	goauth "github.com/davicafu/go-auth-kit"
	"github.com/davicafu/go-auth-kit/store/postgres"
	"github.com/davicafu/go-auth-kit/storetest"
)

func TestUserStore(t *testing.T) {
	storetest.TestUserStore(t, func(t *testing.T) goauth.UserStore {
		return postgres.NewUserStore(newDB(t))
	})
}

// Unset times are stored as NULL, so SQL such as
// "WHERE disabled_at IS NULL" works on the shipped schema.
func TestUserStoreStoresUnsetTimesAsNull(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	now := time.Now()
	err := postgres.NewUserStore(db).Create(ctx, goauth.User{ID: "u1", Email: "a@example.com",
		PasswordHash: "h", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	var isNull bool
	if err := db.QueryRowContext(ctx, `SELECT disabled_at IS NULL FROM goauth_users WHERE id = 'u1'`).Scan(&isNull); err != nil || !isNull {
		t.Fatalf("disabled_at IS NULL = %v (err %v), want true", isNull, err)
	}
}
