# go-auth-kit

> Reusable, production-ready authentication module for Go backends.

`go-auth-kit` is a drop-in foundation for secure authentication, so you stop reimplementing the same patterns in every service. Pick a strategy (cookie sessions or JWT access + refresh tokens), plug in your storage, mount the handlers, and get RBAC, OAuth login, password reset, rate limiting and audit logs out of the box.

> **Status:** release candidate for v1.0.0 (not tagged yet). From v1.0 the public API follows semantic versioning. See [PRODUCT_SPEC.md](./PRODUCT_SPEC.md) for the full scope and design decisions, and [CHANGELOG.md](./CHANGELOG.md).
>
> The license is still to be defined.

## Features

- **Two auth strategies, one config switch**
  - Cookie-based server-side sessions
  - JWT access tokens + revocable refresh tokens
- **RBAC**: roles and permissions with middleware checks (`RequireRole`, `RequirePermission`)
- **OAuth login**: GitHub and Google
- **Password reset** and **magic-link login**, opt-in, with single-use, expiring tokens
- **Passkeys** (WebAuthn), opt-in, in their own module
- **Passwordless**: passwords can be turned off, and accounts created from an email alone
- **Rate limiting** on auth endpoints (in-memory or Redis)
- **Audit logs** for security-relevant events via a pluggable `AuditSink` (default: `log/slog`)
- **Two user-management modes**
  - *Managed*: the module owns registration, credentials (bcrypt) and the users table
  - *External identity*: your service owns users; the module only validates credentials/identities and issues sessions or tokens
- **Framework-friendly**: built on `net/http`; works with chi and echo as it is, and with gin through a one-function adapter
- **Pluggable storage** through interfaces, with Postgres, Redis and in-memory implementations

## Installation

```bash
go get github.com/davicafu/go-auth-kit
```

The package is named `goauth` (Go package names cannot contain hyphens): `import goauth "github.com/davicafu/go-auth-kit"`.

Requires Go 1.26+.

## Try it in the browser

[`examples/demo`](./examples/demo) is a page that drives every flow: register and sign in, roles, passkeys, password reset and magic links (the emails appear in an on-page outbox), and GitHub sign-in when you give it credentials. It also shows go-auth-kit's audit events as they happen.

```bash
cd examples/demo && go run .
# open http://localhost:8090 (use "localhost": passkeys are bound to that name)
# optional: GITHUB_CLIENT_ID=... GITHUB_CLIENT_SECRET=... go run .
#   with http://localhost:8090/auth/oauth/github/callback as the app's callback URL
```

The outbox and event panels are for the demo only; a real application never exposes them.

## Quickstart (in-memory stores)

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
go get github.com/davicafu/go-auth-kit/store/postgres  # users, sessions, refresh tokens, roles, one-time tokens, OAuth identities, passkeys
go get github.com/davicafu/go-auth-kit/store/redis     # sessions, refresh tokens, one-time tokens, rate limiter
```

```go
import (
    "database/sql"
    "os"

    _ "github.com/jackc/pgx/v5/stdlib" // any database/sql Postgres driver works

    "github.com/davicafu/go-auth-kit/store/postgres"
    "github.com/davicafu/go-auth-kit/store/redis" // only for redis.NewSessionStore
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

- **Migrations.** Apply [`store/postgres/migrations`](./store/postgres/migrations) in order (`0001`, `0002`, ...) with any migration tool before starting; they are also exported as `postgres.Migrations` (`embed.FS`). Tables are prefixed `goauth_` and resolved through the connection's `search_path`, so they can live in their own schema. `user_id` columns have no foreign key, so deleting a user's sessions, tokens and roles is up to your application. With `pgxpool`, wrap the pool with `stdlib.OpenDBFromPool`.
- **Cleanup.** Postgres keeps expired rows. Run this periodically (for example daily):

  ```sql
  DELETE FROM goauth_sessions WHERE expires_at < now();
  DELETE FROM goauth_one_time_tokens WHERE expires_at < now(); -- also OAuth state and codes
  DELETE FROM goauth_refresh_tokens WHERE expires_at < now() - interval '30 days'; -- keep revoked tokens a while for audit
  ```

- **Redis.** Needs Redis 7 or later. The session and refresh-token stores need a single node or Sentinel (their constructors panic on a Cluster client); the rate limiter also works on Cluster. Keys expire on their own at `ExpiresAt` by the Redis server's clock, so keep it in sync with the application's (NTP); `redis.WithKeyPrefix` changes the default `goauth:` prefix.

### Running the integration tests

```bash
docker compose up -d
(cd store/postgres && GOAUTH_TEST_POSTGRES_DSN='postgres://goauth:goauth@127.0.0.1:55433/goauth_test?sslmode=disable' go test -race ./...)
(cd store/redis && GOAUTH_TEST_REDIS_ADDR=127.0.0.1:56379 go test -race ./...)
```

Without those variables the integration tests are skipped. Every adapter runs the same contract suites as the in-memory stores ([`storetest`](./storetest)).

## Password reset and magic links

Both are off until configured, and have no endpoints while off. Each one emails a single-use link through a `Mailer` your application implements, so you own the templates, language and email provider:

```go
type Mailer interface {
    Send(ctx context.Context, e goauth.Email) error // e.Kind, e.To, e.URL, e.ExpiresAt
}

goauth.Config{
    // ...
    Mailer:        myMailer,
    OneTimeTokens: postgres.NewOneTimeTokenStore(db), // or redis / memory
    PasswordReset: goauth.EmailLinkConfig{URL: "https://app.example.com/reset"},   // TTL 30 min by default
    MagicLink:     goauth.EmailLinkConfig{URL: "https://app.example.com/sign-in"}, // TTL 15 min by default
}
```

| Endpoint | Body | Answer |
|---|---|---|
| `POST /password/forgot` | `{"email"}` | always `202`, empty |
| `POST /password/reset` | `{"token", "password"}` | `204`; `400 invalid_token` or a password error |
| `POST /magic-link` | `{"email"}` | always `202`, empty |
| `POST /magic-link/verify` | `{"token"}` | signs in like `/login`; `400 invalid_token` |

- **The link opens your page, not go-auth-kit.** go-auth-kit adds `?token=...` to the configured `URL`; your page reads it and POSTs it to go-auth-kit. A token is never used up by a `GET`, because mail scanners and link previews open links on their own.
- **Same answer for every email.** The lookup and the email happen in the background after the `202`, so neither the answer nor its timing shows whether an account exists. Only existing, enabled accounts get an email; magic links do not create accounts. Up to 16 emails are sent at once; beyond that a request is dropped and logged. Each send has 30 seconds (the `Mailer` gets a context with that deadline), and a panic in the `Mailer` is logged instead of crashing the process. Call `a.Flush(ctx)` on shutdown, after stopping the HTTP server, so pending emails finish.
- **A reset** checks the new password first (a weak one does not use up the link), then ends every session or refresh token, stores the new password and invalidates the user's other reset links and pending magic links. Sessions end before the password changes, so a failure never leaves the new password with the old sessions alive. It does not sign the user in.
- `e.URL` contains the token: do not log it.
- For your own flow, use `a.RequestPasswordReset`, `a.ResetPassword`, `a.RequestMagicLink` and `a.VerifyMagicLink`, which run synchronously and return errors.

## Without passwords

`Password: goauth.PasswordConfig{Disabled: true}` turns passwords off: `/register`, `/login`, `/password/forgot` and `/password/reset` answer `404`, their Go functions return `goauth.ErrNotEnabled`, and `PasswordReset` is ignored. `goauth.New` fails unless OAuth or magic links are on, because nobody could sign in for the first time (a passkey can only be added by a signed-in user).

OAuth creates its own accounts. For magic links, which only go to existing accounts, create the account from Go when your application decides to, for example when someone accepts an invitation:

```go
id, err := a.CreateUser(ctx, email) // no password, no email sent
if err != nil && !errors.Is(err, goauth.ErrEmailTaken) {
    return err
}
// id.UserID is set only for a new account
err = a.RequestMagicLink(ctx, email) // emails the sign-in link
```

- **`CreateUser` has no endpoint.** `ErrEmailTaken` reveals that an account exists, so do not pass it on to anonymous clients. It also works with passwords on; the user can then set one through a password reset.
- **An existing account may not belong to the invited person.** With passwords on, anyone can register an email they do not own. Before giving an existing account access to something, let its owner sign in and accept.
- **OAuth does not open these accounts at first.** Accounts are never linked by email, so a user created with `CreateUser` who tries Google first is refused with `account_exists`. They sign in with a magic link once and link the provider from inside the app. The same goes for users who only had a password: turn on magic links before turning passwords off, or they are locked out.
- **Existing passwords** are kept but cannot be used, and work again if you turn passwords back on.
- **There is no password reset to clean up an account.** To take back a compromised one, the user signs in, calls `/logout-all` and deletes the passkeys they do not recognize.

## OAuth sign-in

Off until providers are configured, with no endpoints while off. GitHub and Google come in their own module, so the core does not depend on `golang.org/x/oauth2`; any other provider implements `goauth.OAuthProvider`:

```bash
go get github.com/davicafu/go-auth-kit/oauth
```

```go
import "github.com/davicafu/go-auth-kit/oauth"

goauth.Config{
    // ...
    OAuth: goauth.OAuthConfig{
        CallbackURL: "https://api.example.com/auth",       // where a.Handler() is mounted
        RedirectURL: "https://app.example.com/after-login", // your page, where the browser lands
        Providers:   []goauth.OAuthProvider{oauth.GitHub(ghID, ghSecret), oauth.Google(gID, gSecret)},
    },
    OAuthIdentities: postgres.NewOAuthIdentityStore(db), // or memory
    OneTimeTokens:   postgres.NewOneTimeTokenStore(db),  // state, link tickets, exchange codes
}
```

Register `<CallbackURL>/oauth/<name>/callback` (for example `https://api.example.com/auth/oauth/github/callback`) as the redirect URI with each provider.

| Endpoint | Use |
|---|---|
| `GET /oauth/{provider}/login` | Link or redirect here to sign in; goes to the provider |
| `GET /oauth/{provider}/callback` | The provider returns here; go-auth-kit then redirects to `RedirectURL` |
| `POST /oauth/{provider}/link` | Signed in: returns `{"url"}`; send the browser there to link the provider |
| `POST /oauth/{provider}/link/complete` | Signed in as the same user: `{"code"}` from the landing fragment; `204` |
| `POST /oauth/{provider}/exchange` | JWT only: `{"code"}` from the landing fragment, answers like `/login` |

- **Landing.**
  - Cookie strategy: the session cookie is set, and the browser lands on `RedirectURL`.
  - JWT strategy: the browser lands on `RedirectURL#code=...&provider=...`. Your page POSTs that code to `/oauth/{provider}/exchange` within 60 seconds, once. The fragment never reaches a server.
  - After linking at the provider: `#link_code=...&provider=...`. Your page POSTs the code to `/oauth/{provider}/link/complete` within 60 seconds, signed in as the user who started the link.
  - On failure: `?error=<code>`, one of `access_denied`, `invalid_state`, `account_exists`, `email_unverified`, `account_disabled`, `provider_error`, `server_error` or `rate_limited`.
- **Accounts.** A provider account signs in to the user it is linked to. A new provider account with a **verified** email that no account uses creates an account without a password. The user can set one through password reset, if enabled.
- **No linking by email.** If the email already has an account, the sign-in is refused with `account_exists`. The user signs in another way and links the provider from inside the app. go-auth-kit does not verify emails when someone registers with a password, so linking by email would let anyone who registers someone else's email first share that person's account later.
- **State and PKCE.** Each flow has a single-use `state`, valid for 10 minutes, and a PKCE (S256) verifier kept in an HttpOnly cookie. A callback opened in another browser fails.
- **Linking.** Linking starts with a navigation to go-auth-kit, so the cookie is first-party even when your app is on another domain.
  - The link is stored only when the user who started it completes it. A link URL that ends up in someone else's browser cannot attach their provider account to the sender's account: completing it as anyone else answers `403 link_mismatch`.
  - A provider account already linked to another user answers `409 identity_taken`.
- **A password reset removes every linked provider account.** Whoever controlled the account before the reset, for example someone who registered the email first and linked their own GitHub, loses that way in. The owner can link their own again.
- **Rate limit.** All OAuth endpoints share a limit of 14 per minute per IP.

## Passkeys

Off until a ceremony is configured, with no endpoints while off. The WebAuthn verification comes in its own module, so the core does not depend on a WebAuthn library; it wraps [`go-webauthn`](https://github.com/go-webauthn/webauthn):

```bash
go get github.com/davicafu/go-auth-kit/passkey
```

```go
import "github.com/davicafu/go-auth-kit/passkey"

ceremony, err := passkey.New(passkey.Config{
    RPID:          "example.com",                       // passkeys work on this domain and its subdomains
    RPDisplayName: "Example",
    RPOrigins:     []string{"https://app.example.com"}, // where the browser runs the ceremony
})

goauth.Config{
    // ...
    Passkeys:      goauth.PasskeyConfig{Ceremony: ceremony},
    PasskeyStore:  postgres.NewPasskeyStore(db),       // or memory
    OneTimeTokens: postgres.NewOneTimeTokenStore(db),  // ceremony state between begin and finish
}
```

| Endpoint | Use |
|---|---|
| `POST /passkeys/register/begin` | Signed in: `{"session", "options"}`; see the browser code below |
| `POST /passkeys/register/finish` | Signed in as the same user: `{"session", "credential"}` (the `PublicKeyCredential` as JSON); `201 {"id"}` |
| `POST /passkeys/login/begin` | `{"session", "options"}`; see the browser code below |
| `POST /passkeys/login/finish` | `{"session", "credential"}`; answers like `/login` |
| `GET /passkeys` | Signed in: `{"passkeys": [{"id", "created_at", "last_used_at"}]}` |
| `DELETE /passkeys/{id}` | Signed in: deletes one of your own passkeys; `204` |

`options` is WebAuthn's JSON form, with base64url strings for the binary fields, so the browser decodes it first:

```js
const begin = await post("/auth/passkeys/register/begin");
const credential = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(begin.options.publicKey),
});
await post("/auth/passkeys/register/finish", { session: begin.session, credential: credential.toJSON() });

// Signing in: parseRequestOptionsFromJSON, navigator.credentials.get and /auth/passkeys/login/*.
```

- **Accounts.** A passkey is added to an account that already exists, by a signed-in user. Sign-in needs no email: the authenticator offers the user's passkeys (discoverable credentials).
- **Sessions.** Each `begin` returns a single-use `session`, valid for 5 minutes, for its own ceremony only. A registration is finished only by the user who began it, with the password unchanged since.
- **Fresh credentials.** Registering needs a session or access token issued after the account's last change (`UpdatedAt`, which a password reset or a rehash at login moves); an older one answers `401 unauthenticated`. A JWT access token outlives a reset, so it cannot be used to add a passkey after one. Sign in again to get a fresh one.
- **User verification.** The authenticator must verify the user (PIN or biometrics), since the passkey is the only factor. No attestation is requested.
- **Cloned authenticators.** A sign-in whose signature counter did not increase is refused and logged at Warn. Passkeys whose counter stays at zero, as synced passkeys do, are accepted. The counter is stored with a compare-and-swap, so concurrent sign-ins cannot move it back; the one that loses answers `401`.
- **Limits.** At most 5 passkeys per user (`409 passkey_limit`). All passkey endpoints share a limit of 14 per minute per IP.
- **Errors.** `400 invalid_session`, `400 invalid_passkey` (registration failed verification), `403 account_disabled`, `409 passkey_exists`, and `401 invalid_credentials` for every failed sign-in (unknown passkey, disabled account, failed verification).
- **A password reset removes every passkey of the user,** and voids pending registrations, like linked provider accounts. Set `PasskeyStore` even while passkeys are off, so they stay removed if you turn passkeys on again.

## Frameworks

go-auth-kit is `net/http`: `a.Handler()` is an `http.Handler`, and `Authenticate`, `RequireRole`, `RequirePermission` and their `All` variants are `func(http.Handler) http.Handler` middleware. Handlers read the user with `goauth.FromContext(r.Context())`. Each framework below has a runnable, tested example in [`examples/`](./examples).

| Framework | Mount the endpoints | Protect routes | Example |
|---|---|---|---|
| `net/http` | `mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))` | `a.Authenticate(a.RequireRole("admin")(h))` | [`examples/nethttp`](./examples/nethttp) |
| chi | `r.Mount("/auth", http.StripPrefix("/auth", a.Handler()))` | `r.Use(a.Authenticate)`, `r.With(a.RequireRole("admin"))` | [`examples/chi`](./examples/chi) |
| echo (v4, v5) | `e.Any("/auth/*", echo.WrapHandler(http.StripPrefix("/auth", a.Handler())))` | `echo.WrapMiddleware(a.Authenticate)` | [`examples/echo`](./examples/echo) |
| gin | `r.Any("/auth/*path", gin.WrapH(http.StripPrefix("/auth", a.Handler())))` | `goauthgin.Middleware(a.Authenticate)` | [`examples/gin`](./examples/gin) |

chi and echo need no adapter: they run `net/http` middleware natively (echo through `WrapMiddleware`, which stops the chain when go-auth-kit answers 401 or 403). gin only wraps handlers, so it has a small adapter module:

```bash
go get github.com/davicafu/go-auth-kit/adapters/gin
```

```go
import goauthgin "github.com/davicafu/go-auth-kit/adapters/gin"

api := r.Group("/api", goauthgin.Middleware(a.Authenticate))
api.GET("/admin", goauthgin.Middleware(a.RequireRole("admin")), adminHandler)
// in a handler: id, _ := goauth.FromContext(c.Request.Context())
```

`goauthgin.Middleware` aborts the gin chain when go-auth-kit refuses a request, so no later handler runs.

**Where you mount it matters.** Mount the handler under one prefix and strip it, as above. Set `Cookie.Path` (cookie strategy), `OAuth.CallbackURL` and the email link URLs to match that public prefix.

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
| Managed | `go-auth-kit` (users table, bcrypt hashes) | New services that want auth out of the box |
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
| One-time tokens (reset, magic link, OAuth, passkey ceremonies) | yes | yes | yes |
| OAuth identities | yes | n/a | yes |
| Passkeys | yes | n/a | yes |

> The exact matrix is to be confirmed during implementation.

## Rate limiting

On by default. Each limit is a fixed window that starts at the first request for a key; every request counts, successful ones included. A blocked request gets `429 {"error":"rate_limited"}` with `Retry-After` in seconds, before any password is checked.

| `RateLimits` field | Key | Default |
|---|---|---|
| `LoginPerIP` | client IP (IPv6 by /64) | 14 per minute |
| `LoginPerEmail` | email (stored as its SHA-256) | 7 per 15 minutes |
| `RegisterPerIP` | client IP (IPv6 by /64) | 3 per hour |
| `RefreshPerIP` | client IP (IPv6 by /64) | 42 per minute |
| `EmailLinkPerIP` | client IP, reset and magic-link requests together | 10 per hour |
| `EmailLinkPerEmail` | email hash, both flows together | 3 per hour |
| `TokenUsePerIP` | client IP, `/password/reset` and `/magic-link/verify` | 14 per minute |
| `OAuthPerIP` | client IP, every `/oauth/...` endpoint together | 14 per minute |
| `PasskeyPerIP` | client IP, every `/passkeys...` endpoint together | 14 per minute |

```go
goauth.Config{
    // ...
    RateLimiter: redis.NewRateLimiter(rdb), // nil: in-memory, per process
    RateLimits: goauth.RateLimits{
        LoginPerIP:    goauth.Limit{Requests: 30, Window: time.Minute},
        RegisterPerIP: goauth.Limit{Requests: -1}, // off
    },
    TrustedProxies: []string{"10.0.12.0/28"}, // only your load balancers
}
```

- **Several instances:** the default in-memory limiter counts per process, so use `redis.NewRateLimiter`, which also works on Redis Cluster.
- **Memory limiter size:** it holds at most 100,000 keys, since clients choose them (each email and IPv6 /64 is one). While full, new keys pass uncounted and go-auth-kit logs a warning once; keys it already holds are still limited. Under that load, use Redis.
- **Email keys:** per-email limits key on the email's SHA-256, so a shared limiter does not store addresses in clear. The hash is not secret: anyone who can list the Redis keys can check whether a known email is among them. Restrict access to Redis accordingly.
- **Client IP:** without `TrustedProxies` it is the TCP peer and `X-Forwarded-For` is ignored. **Behind a proxy or load balancer, list it in `TrustedProxies`**, or every client shares the proxy's IP and its limits; go-auth-kit logs a warning the first time it ignores an `X-Forwarded-For` header. The header is read right to left and the first address that is not a trusted proxy is the client, so a client cannot choose its own IP. Entries with a port (`203.0.113.5:51234`) are accepted. **List only the proxies:** every address in a listed range is trusted to write `X-Forwarded-For`, so a client inside it (for example a broad `10.0.0.0/8` that also covers internal clients) can choose the IP go-auth-kit sees, and with it a fresh rate limit per request.
- **Per-email limit:** anyone who knows an email can use up its 7 attempts and block that account's logins for 15 minutes, and repeat it every 15 minutes for as long as they keep sending requests. Successful logins count too, so 8 logins of one account within 15 minutes are blocked. Without this limit, an attack spread over many IPs would have no limit per account. Raise it, or turn it off with `Requests: -1`, if that trade-off does not suit you.
- **Limiter errors** (Redis down) let requests through and are logged at Error: a cache outage does not become a login outage, and bcrypt still slows guessing.

## Audit logs

Security events go to an `AuditSink`. The default writes each one through `Config.Logger` as an Info record with the message `goauth.audit`:

```go
type AuditSink interface {
    Record(ctx context.Context, e goauth.AuditEvent) // no error: auditing never fails a request
}
```

| Event | Outcome | Metadata |
|---|---|---|
| `register` | `success`, `failure` | `reason`: `email_taken`, `invalid_email`, `weak_password`; OAuth sign-ups: `method: oauth`, `provider` |
| `login.success` | `success` | `strategy`, `method` (`password`, `magic_link`, `oauth`, `passkey`), `provider` for OAuth, `passkey_id` for passkeys |
| `login.failure` | `failure` | user ID only when the account exists; the submitted email is never recorded. Magic links: `reason: invalid_token`, `method`. OAuth: `method`, `provider`, `reason` (an error code above, or `invalid_code`). Passkeys: `method`, `reason` (`invalid_session` or `invalid_credentials`) |
| `logout` | `success` | `scope`: `current`, `all` |
| `token.refresh` | `success`, `failure` | `reason`: `invalid`, `revoked`, `expired`, `disabled` |
| `authz.denied` | `denied` | `required_roles` or `required_permissions`, `method`, `path` |
| `ratelimit.exceeded` | `denied` | `endpoint`, `key` (`ip` or `email`) |
| `password.reset.requested`, `magic_link.requested` | `success` | user ID only when the account exists |
| `password.reset.completed` | `success`, `failure` | `reason: invalid_token` on failure |
| `token.revoke` | `success` | `reason: password_reset` (every session or refresh token ended) |
| `oauth.link` | `success`, `failure` | `provider`, `reason` on failure (an error code above, `invalid_code`, `link_mismatch` or `identity_taken`) |
| `passkey.register` | `success`, `failure` | `passkey_id` on success; `reason` on failure (`invalid_session`, `invalid_passkey`, `account_disabled`, `passkey_limit`, `passkey_exists`, `stale_credentials`) |
| `passkey.delete` | `success`, `failure` | `passkey_id`; `reason: not_found` on failure |

Every event also carries its time, user ID (when known), client IP, user agent and request ID. The request ID is the `X-Request-ID` header, cut to 128 printable characters; `Config.RequestID` replaces it. Passwords, tokens, session IDs, OAuth codes and state, and passkey sessions, challenges and credential data are never recorded, and a test checks every flow for them.

## Security notes

- Passwords hashed with **bcrypt** (configurable cost). Inputs above bcrypt's 72-byte limit are rejected. Passwords are Unicode-normalized (NFKC) first.
- Login and password-reset responses do not reveal whether an account exists.
- OAuth uses a single-use `state` and PKCE (S256); a provider email is only used to create an account when the provider says it is verified, and never to link an existing account.
- Passkeys require user verification and discoverable credentials; a signature counter that does not increase is refused.
- Tokens and session IDs are generated with `crypto/rand` and stored hashed.

## Project layout

Each directory with its own `go.mod` is a separate module, so importing the core pulls in no framework, database driver, OAuth or WebAuthn library.

```
go-auth-kit/            package goauth: public API, ports, net/http handlers and middleware
  storetest/            contract test suites shared by all store implementations
  store/memory/         in-memory stores (tests, development)
  store/postgres/       module: Postgres stores and SQL migrations
  store/redis/          module: Redis stores and rate limiter
  oauth/                module: GitHub and Google providers
  passkey/              module: WebAuthn ceremony (go-webauthn)
  adapters/gin/         module: gin adapter
  examples/             modules: net/http, chi, gin and echo examples and a browser demo, each with a test
```

## Roadmap

See the milestones in [PRODUCT_SPEC.md](./PRODUCT_SPEC.md#13-milestones). After v1, a standalone server (`cmd/go-auth-kit-server`) will expose the same features over HTTP for apps written in other languages. Out of scope for v1: MFA/TOTP, email verification and multi-tenancy.

## Contributing

Issues and PRs are welcome once the v1 API stabilizes. Please report security issues privately (contact to be defined).

## License

TBD.
