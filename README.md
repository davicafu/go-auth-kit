# goauth

> Reusable, production-ready authentication module for Go backends.

`goauth` is a drop-in foundation for secure authentication, so you stop reimplementing the same patterns in every service. Pick a strategy (cookie sessions or JWT access + refresh tokens), plug in your storage, mount the handlers, and get RBAC, OAuth login, password reset, rate limiting and audit logs out of the box.

> **Status:** draft / pre-v1. The API shown here is the *target* API and may change. See [PRODUCT_SPEC.md](./PRODUCT_SPEC.md) for the full scope and design decisions.
>
> The license is still to be defined.

## Features

- **Two auth strategies, one config switch**
  - Cookie-based server-side sessions
  - JWT access tokens + revocable refresh tokens
- **RBAC**: roles and permissions with middleware checks (`RequireRole`, `RequirePermission`)
- **OAuth login**: GitHub and Google
- **Password reset** flow with single-use, expiring tokens
- **Rate limiting** on auth endpoints (in-memory or Redis)
- **Audit logs** for security-relevant events via a pluggable `AuditSink` (default: `log/slog`)
- **Two user-management modes**
  - *Managed*: the module owns registration, credentials (bcrypt) and the users table
  - *External identity*: your service owns users; the module only validates credentials/identities and issues sessions or tokens
- **Framework-friendly**: built on `net/http`, with adapters for chi, gin and echo
- **Pluggable storage** through interfaces, with Postgres, Redis and in-memory implementations

## Installation

```bash
go get github.com/davicafu/goauth
```

Requires Go 1.26+.

## Quickstart (works today, in-memory stores)

```go
key, _ := rsa.GenerateKey(rand.Reader, 2048) // in production, load a persistent key

a, err := goauth.New(goauth.Config{
    Strategy:      goauth.StrategyJWT, // or goauth.StrategyCookie with Sessions
    Users:         memory.NewUserStore(),
    RefreshTokens: memory.NewRefreshTokenStore(),
    Roles:         memory.NewRoleStore(), // who holds which role
    RolePermissions: map[string][]string{ // what each role may do; changes go through code review
        "admin":  {"reports:read", "users:manage"},
        "viewer": {"reports:read"},
    },
    JWT: goauth.JWTConfig{
        SigningKey: key, // RS256, >= 2048 bits
        Issuer:     "https://auth.example.com",
        Audience:   "example-api",
    },
})
if err != nil {
    log.Fatal(err)
}

mux := http.NewServeMux()
mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler())) // register, login, logout, logout-all, refresh, me
mux.Handle("GET /.well-known/jwks.json", a.JWKSHandler())    // public keys for any verifier
mux.Handle("GET /hello", a.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    id, _ := goauth.FromContext(r.Context())
    fmt.Fprintf(w, "hello %s", id.Email)
})))
mux.Handle("GET /reports", a.Authenticate(a.RequirePermission("reports:read")(reportsHandler()))) // 403 without it
http.ListenAndServe(":8080", mux)
```

Roles are assigned in Go, for example from an admin tool: `a.AssignRole(ctx, userID, "viewer")`. With cookies a change applies on the next request; with JWT it applies at the next login or `/refresh`, because roles are signed into the access token. `a.Can(ctx, "reports:read")` checks a permission inside a handler, and `GET /auth/me` lists the user's roles and permissions.

The same code is compiled as [`Example`](./example_test.go). Try it:

```bash
curl -X POST localhost:8080/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse"}'
curl -X POST localhost:8080/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse"}'
curl localhost:8080/hello -H "Authorization: Bearer <access_token>"
```

## Persistent stores

Postgres and Redis adapters live in their own modules, so the core never pulls in a database driver:

```bash
go get github.com/davicafu/goauth/store/postgres  # users, sessions, refresh tokens, roles
go get github.com/davicafu/goauth/store/redis     # sessions, refresh tokens
```

```go
import (
    "database/sql"
    "os"

    _ "github.com/jackc/pgx/v5/stdlib" // any database/sql Postgres driver works

    "github.com/davicafu/goauth/store/postgres"
    "github.com/davicafu/goauth/store/redis" // only for redis.NewSessionStore
)

db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
// ...
a, err := goauth.New(goauth.Config{
    Strategy: goauth.StrategyCookie,
    Users:    postgres.NewUserStore(db),
    Sessions: postgres.NewSessionStore(db), // or redis.NewSessionStore(rdb)
    Roles:    postgres.NewRoleStore(db),
    RolePermissions: map[string][]string{"viewer": {"reports:read"}},
})
```

- **Migrations.** Apply [`store/postgres/migrations`](./store/postgres/migrations) with any migration tool before starting; they are also exported as `postgres.Migrations` (`embed.FS`). Tables are prefixed `goauth_` and resolved through the connection's `search_path`, so they can live in their own schema. `user_id` columns have no foreign key, so deleting a user's sessions, tokens and roles is up to your application. With `pgxpool`, wrap the pool with `stdlib.OpenDBFromPool`.
- **Cleanup.** Postgres keeps expired rows. Run this periodically (for example daily):

  ```sql
  DELETE FROM goauth_sessions WHERE expires_at < now();
  DELETE FROM goauth_refresh_tokens WHERE expires_at < now() - interval '30 days'; -- keep revoked tokens a while for audit
  ```

- **Redis.** Needs Redis 7 or later, single node or Sentinel (Cluster is not supported). Keys expire on their own at `ExpiresAt` by the Redis server's clock, so keep it in sync with the application's (NTP); `redis.WithKeyPrefix` changes the default `goauth:` prefix. The constructors panic on a `*redis.ClusterClient`.

### Running the integration tests

```bash
docker compose up -d
(cd store/postgres && GOAUTH_TEST_POSTGRES_DSN='postgres://goauth:goauth@127.0.0.1:55433/goauth_test?sslmode=disable' go test -race ./...)
(cd store/redis && GOAUTH_TEST_REDIS_ADDR=127.0.0.1:56379 go test -race ./...)
```

Without those variables the integration tests are skipped. Every adapter runs the same contract suites as the in-memory stores ([`storetest`](./storetest)).

## Target API (later milestones)

Rate limiting and audit (M5):

```go
a, err := goauth.New(goauth.Config{
    Strategy:      goauth.StrategyJWT,
    Users:         postgres.NewUserStore(db),
    RefreshTokens: postgres.NewRefreshTokenStore(db),
    JWT: goauth.JWTConfig{
        SigningKey: mustLoadRSAKey("AUTH_JWT_PRIVATE_KEY"),
        Issuer:     "https://auth.example.com",
        Audience:   "example-api",
    },
    Roles:         postgres.NewRoleStore(db),
    RateLimiter:   redis.NewRateLimiter(rdb),
    Audit:       goauth.NewSlogAuditSink(slog.Default()),
})
```

### With chi / gin / echo

```go
import goauthchi "github.com/davicafu/goauth/adapters/chi"

r := chi.NewRouter()
r.Mount("/auth", goauthchi.Handler(a))
r.With(goauthchi.Authenticate(a), goauthchi.RequireRole(a, "admin")).Get("/admin", adminHandler)
```

Equivalent adapters live in `adapters/gin` and `adapters/echo`.

## Auth strategies

### Cookie sessions

- Random 256-bit session ID stored **hashed** server-side (Postgres, Redis or memory).
- Cookie flags: `HttpOnly`, `Secure`, `SameSite=Lax` (configurable).
- CSRF protection for state-changing requests.

### JWT access + refresh

- Short-lived access token (default 15 min), sent as `Authorization: Bearer`.
- Signed with **RS256**. Public keys are published at `/.well-known/jwks.json`, so any service, in any language, can verify tokens with a standard JWT library. Keys carry a `kid` for rotation.
- Opaque refresh token with a **fixed expiry**, stored hashed and **revocable** (single token, all tokens of a user, or by device).
- Refresh tokens are **not rotated** on use. See the security notes in the spec for trade-offs and mitigations.

## User management modes

| Mode | Who owns users | Typical use |
|------|----------------|-------------|
| Managed | `goauth` (users table, bcrypt hashes) | New services that want auth out of the box |
| External identity | Your service, via a `UserProvider` interface | Services with an existing user model |

Both modes are selected through configuration.

## Storage

All persistence goes through small interfaces (repositories). Reference implementations:

| Concern | Postgres | Redis | Memory |
|---------|:--------:|:-----:|:------:|
| Users / credentials | yes | n/a | yes (tests) |
| Sessions | yes | yes | yes |
| Refresh tokens | yes | yes | yes |
| Rate limiting | n/a | yes | yes |
| Password reset tokens | yes | yes | yes |

> The exact matrix is to be confirmed during implementation.

## Rate limiting

Applied to login, register, refresh, password-reset and OAuth endpoints. Keyed by IP and, where relevant, by identifier (email/username). Backends: in-memory (single instance) or Redis (shared across instances).

## Audit logs

Events (login success/failure, logout, token refresh/revoke, password reset requested/completed, OAuth login, role/permission denials, rate-limit hits) are emitted to an `AuditSink`:

```go
type AuditSink interface {
    Record(ctx context.Context, e AuditEvent) error
}
```

The default sink writes structured logs with `log/slog` to stdout. Secrets, passwords and raw tokens are never logged.

## Security notes

- Passwords hashed with **bcrypt** (configurable cost). Inputs above bcrypt's 72-byte limit are rejected. Passwords are Unicode-normalized (NFKC) first.
- Login and password-reset responses do not reveal whether an account exists.
- OAuth uses `state` and PKCE; provider emails are only trusted when verified by the provider.
- Tokens and session IDs are generated with `crypto/rand` and stored hashed.

## Project layout (planned)

```
goauth/
  *.go               public API, ports and core services (package goauth)
  storetest/         contract test suites shared by all store implementations
  httpx/             net/http handlers and middleware
  adapters/          chi, gin, echo
  oauth/             GitHub, Google providers
  ratelimit/         limiter interface + memory implementation
  audit/             AuditSink + slog implementation
  store/
    postgres/
    redis/
    memory/
  examples/
```

## Roadmap

See the milestones in [PRODUCT_SPEC.md](./PRODUCT_SPEC.md#13-milestones). After v1, a standalone server (`cmd/goauth-server`) will expose the same features over HTTP for apps written in other languages. Out of scope for v1: MFA/TOTP, email verification and multi-tenancy.

## Contributing

Issues and PRs are welcome once the v1 API stabilizes. Please report security issues privately (contact to be defined).

## License

TBD.
