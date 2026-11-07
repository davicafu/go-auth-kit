// Package postgres implements the goauth store ports on PostgreSQL through
// database/sql. It imports no driver: open the *sql.DB with the driver of
// your choice, for example github.com/jackc/pgx/v5/stdlib.
//
// Apply the SQL files in Migrations (also in the migrations directory) with
// any migration tool before using the stores. Tables are resolved through
// the connection's search_path, so they can live in any schema.
package postgres

import (
	"embed"
	"errors"
	"time"
)

// Migrations holds the schema as numbered up and down SQL files, for tools
// that read migrations from an fs.FS.
//
//go:embed migrations/*.sql
var Migrations embed.FS

var errDuplicate = errors.New("postgres: duplicate key")

// nullTime maps the zero time, which goauth uses for "not set", to NULL.
func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// fromNull maps NULL back to the zero time.
func fromNull(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}
