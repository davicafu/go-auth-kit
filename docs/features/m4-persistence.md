# M4 Persistence

Objective: Postgres and Redis implementations of the store ports, SQL migrations, and the shared contract suites running against them (PRODUCT_SPEC.md §8.2, §10, NFR-3, NFR-4, M4).
Branch: `feat/m4-persistence` (from `feat/m3-rbac`). Test runner: `go test -race ./...` in each module, with Postgres and Redis from `compose.yaml`. Delivery: local commits only, no push.

## Scope

In scope:

- Module `github.com/davicafu/go-auth-kit/store/postgres`: `UserStore`, `SessionStore`, `RefreshTokenStore`, `RoleStore`, plus SQL migrations.
- Module `github.com/davicafu/go-auth-kit/store/redis`: `SessionStore`, `RefreshTokenStore`.
- Every adapter passes the existing `storetest` suites.
- `compose.yaml` with Postgres and Redis for local and CI tests.

Non-goals (later milestones):

- `ResetTokenStore` (M6, with password reset) and the Redis `RateLimiter` (M5).
- `UserStore` in Redis (n/a in §8.2).
- A migration runner: the SQL files work with any tool.
- Caching role or user reads (M2 review #7, M3 review #5): revisit only with benchmarks.

## Specs

- S1 (G3/D3) "Storage-agnostic core: all persistence behind interfaces, with Postgres, Redis and in-memory implementations."
- S2 (§8.2) Postgres: UserStore, SessionStore, RefreshTokenStore. Redis: SessionStore, RefreshTokenStore. RoleStore in Postgres (D15, M3 non-goal).
- S3 (D11) "Framework adapters and store drivers live in their own nested modules. Importing the core must not pull in chi, gin, echo, Postgres or Redis dependencies."
- S4 (§10) "Migrations are shipped as plain SQL files, usable with any migration tool."
- S5 (NFR-3) "contract tests shared by all store implementations (the same test suite must pass for Postgres, Redis and memory)."
- S6 (NFR-4) "Integration tests with real Postgres/Redis (e.g. testcontainers)."

Decisions (approved 2026-11-07: "si, todo bien"):

- C1. Postgres adapter on `database/sql`: one constructor per store, `postgres.NewUserStore(db *sql.DB)` and so on (see L4). The module needs no driver dependency; the app picks one (`pgx/v5/stdlib`, which is also what the tests use, or `lib/pq`). Unique conflicts use `INSERT ... ON CONFLICT DO NOTHING` plus the affected row count, so no driver-specific error types are needed. Trade-off: `pgxpool` users wrap the pool with `stdlib.OpenDBFromPool`, and it is slightly slower than native pgx.
- C2. Tables are prefixed `goauth_` (`goauth_users`, `goauth_sessions`, `goauth_refresh_tokens`, `goauth_user_roles`) so they do not collide with the app's own `users` table.
- C3. No foreign keys to `goauth_users`: sessions, tokens and roles store `user_id` as text, so the same tables serve external-identity mode (FR-14), where users live in the app. Deleting a user's rows is the app's job.
- C4. Migrations in `store/postgres/migrations/0001_init.up.sql` and `.down.sql`, also exported as `postgres.Migrations` (`embed.FS`) for tools that read a filesystem.
- C5. Redis adapter on `github.com/redis/go-redis/v9`, taking `redis.UniversalClient` (single node and Sentinel; not Cluster, see L10). Requires Redis 7 (`PEXPIRETIME`). Keys expire at `ExpiresAt`; a per-user set indexes sessions and tokens for `DeleteAllForUser` / `RevokeAllForUser`, and Lua scripts keep each write atomic. Keys are prefixed `goauth:` and the prefix is configurable with `WithKeyPrefix`.
- C6. Integration tests read `GOAUTH_TEST_POSTGRES_DSN` and `GOAUTH_TEST_REDIS_ADDR` and are skipped when unset; `compose.yaml` starts both. This replaces testcontainers, which would add a large dependency tree to each module's `go.mod`. Each test gets an isolated schema (Postgres) or key prefix (Redis).
- C7. The nested modules require the core through `replace github.com/davicafu/go-auth-kit => ../..` until the first tagged release; the release removes it.

## Seams under test (confirmed 2026-11-07)

| Seam | Catches | Misses |
|------|---------|--------|
| `storetest.Test*Store` against each Postgres and Redis adapter | Any adapter breaking a port: lookups, conflicts, CAS on password hash, idempotent delete/revoke, per-user isolation, time round-trip | Behaviour under load |
| Migrations up → down → up on an empty schema | Broken or non-reversible SQL | Upgrades from future schemas |
| `goauth.New` with the Postgres stores: register → login → `/me` over HTTP, both strategies | Wiring and `time.Time`/NULL mapping as the core uses it | — |
| Redis expiry: a session or token is gone after its `ExpiresAt` | Keys that never expire (unbounded memory) | — |

## Tasks

- [x] T1 S4 S6: `compose.yaml`, Postgres module skeleton, migrations, test harness with per-test schema. Route: inline.
- [x] T2 S2 S5: Postgres `UserStore`. Route: inline.
- [x] T3 S2 S5: Postgres `SessionStore`, `RefreshTokenStore`, `RoleStore`. Route: inline.
- [x] T4 S2 S5: Redis module, `SessionStore`, `RefreshTokenStore`, expiry. Route: inline.
- [x] T5 S1 S3: end-to-end test with the Postgres stores; README (stores, migrations, how to run integration tests). Route: inline.

## Log

- L1 (2026-11-07) User: "si", to continuing with M4 (Postgres and Redis stores).
- L2 (2026-11-07) Verified: Docker 20.10.2 with `docker compose` is available locally; the core lowercases emails before they reach `UserStore`, so stores compare emails exactly.
- L3 (2026-11-07) User approved C1–C7 and the seams: "si, todo bien".
- L4 (2026-11-07) C1 refined: a single `postgres.New(db)` cannot implement every port, because `UserStore.Create` and `SessionStore.Create` share a name with different signatures. One constructor per store, as in `store/memory`.
- L5 (2026-11-07) Port 55432 was taken by another local project's container (`rvcheck_db_1`), so `compose.yaml` publishes Postgres on 55433 and Redis on 56379. The project's own containers were left untouched.
- L6 (2026-11-07) T1: migration up → down → up test passes against Postgres 17 (verified with `-v` that it runs, not skips). Each test uses its own schema through `search_path`.
- L7 (2026-11-07) T2: RED (`undefined: postgres.NewUserStore`) → GREEN on the shared suite, including 16 concurrent creates with one email. Mutations killed: email conflict not mapped, no CAS, no `ON CONFLICT`. A mutation storing the zero time instead of NULL survived the contract, which cannot see it; a Postgres-specific test now pins NULL, because the shipped schema is part of this adapter's contract.
- L8 (2026-11-07) T3: RED (`undefined: NewSessionStore`...) → GREEN. Mutations killed: Revoke and RevokeAllForUser overwriting `revoked_at`, silent Touch of an unknown session, DeleteAllForUser touching other users, non-idempotent Assign. Checks for the module: golangci-lint 0, gosec 0, govulncheck 0.
- L9 (2026-11-07) Expired sessions and tokens are not deleted by the stores (no purge method in the ports); the README will give a cleanup statement instead of adding API outside the approved scope.
- L10 (2026-11-07) Deviation from C5: Redis Cluster is not supported. Each script touches an entry and its user index, which land in different hash slots (`CROSSSLOT`), and they cannot share a slot because entries are looked up by hash without the user ID. Documented in the package doc.
- L11 (2026-11-07) The contract suites for sessions and refresh tokens used fixed 2026-01-02 times, which Redis expires against the real clock. They now use `time.Now()` truncated to seconds, and the port docs state that a store may delete an entry once `ExpiresAt` has passed. Memory and Postgres still pass.
- L12 (2026-11-07) T4: RED (no package) → GREEN. Mutations killed: entry never expires, index expiry shortened, index never expires, revoke overwrites `revoked_at`, duplicate create overwrites, DeleteAllForUser keeps sessions. Survived: times truncated to milliseconds, which the whole-second contract cannot see and the core does not depend on; accepted as equivalent. Checks for the module: golangci-lint 0, gosec 0, govulncheck 0.
- L13 (2026-11-07) T5: `TestAuthOnPostgres` runs register → login → `RequirePermission` → `/me` → logout over HTTP with every store on Postgres, for both strategies. It passed on the first run: it is a wiring test over code already built test-first, so there was no RED to observe. README: new "Persistent stores" section (installation, migrations, no foreign keys, cleanup SQL, Redis requirements, how to run the integration tests).
- L14 (2026-11-07) `/code-review high a11db07..HEAD`: 9 findings, verified against the code.
  - Fixed, each with a RED test observed first where behaviour changed:
    - #1: the Redis per-user index never dropped expired members, and each create pushed its expiry later, so an active user's index grew without bound. It is now a sorted set scored by expiry, pruned on every create.
    - #2: Redis expires keys by its own clock; a create already expired by that clock returned success and the key vanished at once. It now returns an error, and the docs require the clocks to agree.
    - #3: the e2e test never showed `/refresh` working before logout and ignored JSON decode errors. It now refreshes and decodes strictly; a store whose `Get` always misses fails it.
    - #4: a `*goredis.ClusterClient` was accepted and failed on the first login with `CROSSSLOT`. The constructors now panic at wiring time.
    - #5: Redis stored times as Unix nanoseconds, which overflow after 2262. They are now RFC 3339 with nanoseconds.
    - #7: `RowsAffected` errors in `UserStore` were not wrapped with `postgres:`; one helper now serves every caller.
    - #8: `revokeScript` chose its mode from an empty-string sentinel; split into one script per mode.
    - #9: README snippet imports, and the `pgxpool` note moved from the Redis bullet to Postgres.
  - Not changed: #6, contract times truncated to seconds. Sub-second precision is not part of the ports and the core does not depend on it; requiring it would reject stores with second-precision columns.
  - The first version of the index test passed with the prune removed, because the index expired with its last members; a long-lived entry now keeps it alive and the mutation fails it. Mutations killed: no prune, no past-expiry check, no cluster check, RevokeAllForUser revokes nothing, refresh store `Get` always misses. Checks for all three modules: `go test -race` green, golangci-lint 0, gosec 0, govulncheck 0.
