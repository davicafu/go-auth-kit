package postgres_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/davicafu/go-auth-kit/store/postgres"
)

const dsnEnv = "GOAUTH_TEST_POSTGRES_DSN"

// newDB returns a connection whose search_path is a fresh schema with the
// migrations applied. The schema is dropped when the test ends.
func newDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s not set; start compose.yaml to run the Postgres tests", dsnEnv)
	}
	ctx := context.Background()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	schema := "goauth_test_" + strings.ToLower(rand.Text()[:12])
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE") })

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	migrate(t, db, "up")
	return db
}

// migrate applies every migration in direction: "up" in order, "down" in
// reverse order.
func migrate(t *testing.T, db *sql.DB, direction string) {
	t.Helper()
	files, err := fs.Glob(postgres.Migrations, fmt.Sprintf("migrations/*.%s.sql", direction))
	if err != nil || len(files) == 0 {
		t.Fatalf("migrations %s: %v", direction, err)
	}
	slices.Sort(files)
	if direction == "down" {
		slices.Reverse(files)
	}
	for _, f := range files {
		b, err := postgres.Migrations.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(context.Background(), string(b)); err != nil {
			t.Fatalf("migrate %s: %v", f, err)
		}
	}
}

func TestMigrationsAreReversible(t *testing.T) {
	db := newDB(t)
	migrate(t, db, "down")
	var n int
	err := db.QueryRowContext(context.Background(),
		"SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()").Scan(&n)
	if err != nil || n != 0 {
		t.Fatalf("tables after down = %d (err %v), want 0", n, err)
	}
	migrate(t, db, "up")
}
