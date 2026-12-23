# Product Spec: go-auth-kit

**Status:** Draft v0.1
**Module path:** `github.com/davicafu/go-auth-kit`

## 1. Summary

`go-auth-kit` is a reusable Go authentication module for production-ready backends. It provides configurable authentication strategies (cookie sessions or JWT access + refresh tokens), RBAC, OAuth login (GitHub, Google), password reset, rate limiting on auth endpoints and security-oriented audit logs.

**Objective:** a drop-in foundation for secure auth, so the same patterns are not reimplemented in every service.

## 2. Goals

- G1. One module, two strategies (cookie sessions / JWT + refresh), selected by configuration.
- G2. Secure defaults: the default configuration should be safe to run in production.
- G3. Storage-agnostic core: all persistence behind interfaces, with Postgres, Redis and in-memory implementations.
- G4. Works with `net/http`, chi, gin and echo: chi and echo run its `net/http` middleware natively, and gin has an adapter module (M9).
- G5. Works both for services that want the module to own users and for services that already have their own user model.
- G6. Auditable: security events are emitted in a structured way.

## 3. Non-goals (v1)

- MFA / TOTP
- Email verification
- Multi-tenancy
- Acting as a standalone identity provider / OIDC server
- Additional OAuth providers beyond GitHub and Google (the provider interface must allow adding them later)
- Admin UI

## 4. Target users

Go backend developers building services (monoliths or microservices) who need authentication and authorization and want a vetted, consistent implementation to reuse across projects.

## 5. Decisions log

| # | Decision | Notes |
|---|----------|-------|
| D1 | Deliverables: `README.md` + `PRODUCT_SPEC.md` | Separate files |
| D2 | HTTP layer: `net/http` core; an adapter only where a framework cannot run `net/http` middleware (gin), tested examples for chi and echo | Core must not depend on any framework. Decided 2026-11-12 (M9): chi and echo need no wrapper, so a module for them would add nothing |
| D3 | Persistence: interfaces + Postgres, Redis and in-memory implementations | |
| D4 | User management: both modes, selectable by config | Managed mode and external-identity mode |
| D5 | Audit: `AuditSink` interface + `slog` (stdout) implementation | Other sinks can be added by users |
| D6 | v1 scope: only what is listed in section 1 | No MFA, email verification or multi-tenancy |
| D7 | JWT refresh tokens: fixed expiry, revocable, no rotation | See 7.2 for trade-offs |
| D8 | Password hashing: bcrypt by default | See 7.3 |
| D9 | Rate limiting: interface with in-memory and Redis implementations | |
| D10 | Module path `github.com/davicafu/go-auth-kit`, minimum Go 1.26 | Matches the Go release policy (two supported releases: 1.26 and 1.27) and the `go 1.26.0` directive of the current `golang.org/x/crypto`; staying on 1.22 would pin an outdated crypto library |
| D11 | Framework adapters and store drivers live in their own nested modules | Importing the core must not pull in chi, gin, echo, Postgres or Redis dependencies |
| D12 | Passwords are normalized with Unicode NFKC before validation and hashing | Same visible password gives the same bytes across systems; must be decided before any hash is stored, since changing it later invalidates them. Adds `golang.org/x/text` |
| D13 | JWT access tokens are signed with RS256; every key has a `kid` and the public keys are published as a JWKS | Any app, in any language, can verify tokens with a standard JWT library and the public key, without holding a secret that could also mint tokens. RS256 over EdDSA for the widest library and gateway support; EdDSA can be added later without breaking changes. No HS256 |
| D14 | Post-v1: a standalone HTTP server (`cmd/go-auth-kit-server`, own module) built on the library | Lets non-Go apps use go-auth-kit over HTTP. The library stays the product for Go apps; the server only adds configuration, wiring and packaging |
| D15 | RBAC is hybrid: the role → permissions map is defined in code (`Config.RolePermissions`); user → role assignments live in a `RoleStore` | Changing what a role may do goes through a reviewed PR; assigning a role to a user is a runtime operation. Permission checks need no store read. With JWT, roles are signed into the access token, so a change applies at the next login or refresh |
| D16 | Rate limits are on by default (in-memory limiter unless one is configured), in fixed windows: login 14/min per IP and 7/15 min per email, register 3/hour per IP, refresh 42/min per IP. A limiter error lets requests through | Brute-force protection without configuration; the per-email limit caps attacks spread over many IPs, at the cost of a 15-minute login block an attacker can trigger for a known email. Failing open keeps a Redis outage from becoming a login outage |
| D17 | Every sign-in method beyond email + password (password reset, magic link, OAuth, passkeys) is opt-in: a method that is not configured has no endpoints. Delivered as M6 (reset + magic link), M7 (OAuth), M8 (passkeys) | Requested 2026-11-08: "me gustaría también que se pudiera la osoivkifad de passkey y magiclink todo según seleccione y active quien use el kit" (sic). Reset and magic link share one mechanism (a single-use token sent by email); passkeys depend on `go-webauthn/webauthn`, whose dependency tree belongs in its own nested module (D11) |
| D18 | OAuth never links an existing account by email: a provider account whose email already has an account is refused (`account_exists`), and linking is explicit, from a signed-in session, and completes only for the user who started it. A password reset removes every linked identity. Under JWT, the callback hands the app a 60-second single-use exchange code in the URL fragment | Approved 2026-11-08 ("si, se garantiza la seguridad siempre en un modulo como este"). go-auth-kit does not verify emails at password registration, so linking by email would allow account pre-hijacking. Resolves the open question on account linking |
| D19 | Passkeys are added only by a signed-in user (no sign-up with a passkey), at most 5 per user, with user verification and discoverable credentials required and no attestation. Ceremony state is a 5-minute single-use one-time token. A sign-in whose signature counter did not increase is refused. A password reset removes every passkey | Approved 2026-11-11 ("limita a máximo 5 passkeys por usuario; lod emas si lo apruebo", sic). The reset rule follows D18: whoever controlled the account before the reset loses a passkey they registered |
| D20 | Passwords can be turned off (`Config.Password.Disabled`), which needs OAuth or magic links. Accounts can be created from an email alone, only from Go (`Auth.CreateUser`) | Requested 2026-12-23. On by default, so existing applications see no change. No public endpoint: each application decides when an account is created. See docs/features/passwordless.md |

## 6. Functional requirements

### 6.1 Strategies

- **FR-1** The strategy is chosen at construction time: `StrategyCookie` or `StrategyJWT`.
- **FR-2** Application code uses the same middleware (`Authenticate`) and the same identity accessor (`goauth.FromContext(ctx)`) regardless of strategy.

### 6.2 Cookie sessions

- **FR-3** Session IDs are random (256-bit, `crypto/rand`) and stored hashed server-side.
- **FR-4** Cookie attributes: `HttpOnly`, `Secure`, `SameSite=Lax` by default; name, domain, path and TTL configurable.
- **FR-5** Session expiry: absolute TTL plus optional idle timeout.
- **FR-6** CSRF protection for state-changing requests (Origin/Referer check and/or double-submit token).
- **FR-7** Logout invalidates the session server-side. "Logout everywhere" invalidates all sessions of a user.

### 6.3 JWT access + refresh

- **FR-8** Access token: JWT signed with RS256 (D13), short TTL (proposed default 15 min), carries subject, roles and issuer/audience claims, and a `kid` header naming the signing key.
- **FR-8b** Public keys are published as a JWKS at `GET /.well-known/jwks.json`. Key rotation: a new key signs new tokens while old public keys stay in the JWKS until every token they signed has expired.
- **FR-9** Refresh token: opaque random value, stored hashed, with a **fixed expiry** (proposed default 30 days).
- **FR-10** Refresh tokens are **revocable**: individually, per device/session, or all for a user.
- **FR-11** `POST /refresh` exchanges a valid refresh token for a new access token. The refresh token is **not rotated**.
- **FR-12** Revoke all refresh tokens of a user on password change and password reset.

### 6.4 Users and credentials (two modes)

- **FR-13 Managed mode:** the module provides registration, login by email + password, password hashing and a users store.
- **FR-14 External identity mode:** the service implements a `UserProvider` interface (lookup by ID/email, verify credentials or map OAuth identity to a user). The module never touches the service's user table directly.
- **FR-15** In both modes the module emits the same events and applies the same rate limits and RBAC checks.

### 6.5 RBAC

- **FR-16** Users have one or more roles; roles map to permissions.
- **FR-17** Middleware: `RequireRole(roles...)`, `RequirePermission(perms...)`, with "any of" semantics by default and an "all of" option.
- **FR-18** A programmatic API: `a.Can(ctx, "reports:read")`.
- **FR-19** Denials return `403` and generate an audit event.

### 6.6 OAuth login (GitHub, Google)

- **FR-20** Authorization Code flow with `state` and PKCE.
- **FR-21** Provider interface so new providers can be added without changing the core.
- **FR-22** Identities are stored as `(provider, provider_user_id)` linked to a user.
- **FR-23** Account linking by email is only allowed when the provider asserts the email is verified.
- **FR-24** On success, the module issues a session or tokens according to the configured strategy.

### 6.7 Password reset

- **FR-25** `forgot` accepts an email and always responds the same way, whether or not the account exists.
- **FR-26** Reset tokens are random, stored hashed, single-use and short-lived (proposed default 30 min).
- **FR-27** Delivery goes through a `Mailer` (or `ResetNotifier`) interface supplied by the service. The module does not send email itself.
- **FR-28** Completing a reset revokes existing sessions/refresh tokens.

### 6.7b Magic link

- **FR-38** Opt-in passwordless login: `POST /magic-link` accepts an email and always responds the same way; an existing, enabled account receives a single-use, short-lived link through the `Mailer`.
- **FR-39** The link is consumed by `POST /magic-link/verify`, which signs the user in with the configured strategy. Tokens are random, stored hashed and single-use.

### 6.7c Without passwords

- **FR-42** Passwords can be turned off: registration, login by password and password reset have no endpoints. Construction fails if neither OAuth nor magic links are enabled.
- **FR-43** A Go function creates an account without a password from an email. It has no endpoint.

### 6.9 Passkeys

- **FR-40** Opt-in WebAuthn passkeys: a signed-in user can register passkeys, and a user can sign in with one (discoverable credentials), issuing a session or tokens per the configured strategy.
- **FR-41** Passkey support lives in its own nested module, so the core does not depend on a WebAuthn library.

### 6.5b Rate limiting

- **FR-29** A `RateLimiter` interface with in-memory and Redis implementations.
- **FR-30** Applied to: login, register, refresh, forgot/reset password and OAuth callback.
- **FR-31** Keyed by client IP and, where applicable, by identifier (email/username). Limits and windows are configurable per endpoint.
- **FR-32** Exceeded limits return `429` with `Retry-After` and generate an audit event.
- **FR-33** Client IP resolution must be explicit and configurable (trusted proxies, `X-Forwarded-For` handling) to avoid spoofing.

### 6.8 Audit logs

- **FR-34** `AuditSink` interface; default implementation writes structured logs through `log/slog` to stdout.
- **FR-35** Event types (initial list): `register`, `login.success`, `login.failure`, `logout`, `token.refresh`, `token.revoke`, `password.reset.requested`, `password.reset.completed`, `password.changed`, `oauth.login`, `oauth.link`, `authz.denied`, `ratelimit.exceeded`. OAuth sign-ins are `login.success` with `method: oauth` and `provider` rather than a separate `oauth.login` event (M7). Passkey sign-ins are `login.success` with `method: passkey`; `passkey.register` and `passkey.delete` record changes to a user's passkeys (M8).
- **FR-36** Each event includes timestamp, event type, outcome, user ID (if known), client IP, user agent, request ID and non-sensitive metadata.
- **FR-37** Passwords, tokens, session IDs, reset tokens and OAuth codes are **never** logged.

## 7. Security requirements

### 7.1 General

- **SR-1** All secrets and identifiers come from `crypto/rand`.
- **SR-2** Session IDs, refresh tokens and reset tokens are stored hashed (SHA-256 is sufficient for high-entropy random tokens).
- **SR-3** Token and hash comparisons use constant-time functions.
- **SR-4** Login responses and timing must not reveal whether an account exists (generic error, dummy hash comparison for unknown users).
- **SR-5** The JWT verifier pins the allowed algorithm (RS256) and validates `exp`, `nbf`, `iss`, `aud`. `alg: none` and HMAC algorithms are never accepted (prevents algorithm-confusion attacks that use the public key as an HMAC secret).
- **SR-6** Secure defaults on startup: refuse to start without a signing key, or with an RSA key shorter than 2048 bits.

### 7.2 Fixed-expiry refresh tokens (D7)

Not rotating refresh tokens keeps the implementation simpler and avoids race conditions between concurrent refresh requests, but a stolen refresh token stays valid until it expires or is revoked. Required mitigations:

- Per-device/session listing and revocation (FR-10).
- Revoke-all on password change/reset (FR-12).
- Refresh tokens stored hashed and bound to metadata (user agent, IP at issuance) for audit purposes.
- Documented recommendation for a conservative `RefreshTTL`.

> Open question: do you want an optional "rotation" flag as a future (post-v1) extension?

### 7.3 Password hashing (D8)

- bcrypt with configurable cost (proposed default: 12).
- bcrypt truncates input at 72 bytes: reject longer passwords (or pre-hash, to be decided) instead of silently truncating.
- Hasher behind a `PasswordHasher` interface to allow migration (e.g. to argon2id) without breaking the module. Support transparent rehash on login when cost changes.
- Basic password policy hook (minimum length, optional breach-check callback).
- Passwords are normalized with Unicode NFKC before length checks and hashing (D12).

## 8. Architecture

### 8.1 Layers

```
HTTP adapters (net/http, chi, gin, echo)
        │
   Handlers & middleware (httpx)
        │
   Core services (auth): login, register, refresh, reset, oauth, rbac
        │
   Ports (interfaces): UserStore, SessionStore, RefreshTokenStore,
                       ResetTokenStore, RateLimiter, AuditSink,
                       Mailer, UserProvider, PasswordHasher, OAuthProvider
        │
   Implementations: store/postgres, store/redis, store/memory
```

The core packages must not import any web framework or database driver.

### 8.2 Persistence matrix

| Port | Postgres | Redis | Memory |
|------|:--------:|:-----:|:------:|
| UserStore | yes | n/a | yes |
| SessionStore | yes | yes | yes |
| RefreshTokenStore | yes | yes | yes |
| ResetTokenStore | yes | yes | yes |
| RateLimiter | n/a | yes | yes |

### 8.3 Configuration

Single `Config` struct with functional options for advanced cases. Highlights:

- `Strategy`, `Mode` (managed / external identity)
- `JWT{SigningKey, VerificationKeys, Issuer, Audience, AccessTTL, RefreshTTL}`
- `Cookie{Name, Domain, Path, Secure, SameSite, TTL, IdleTimeout}`
- `Password{BcryptCost, MinLength}`
- `RateLimiter`, `RateLimits{LoginPerIP, LoginPerEmail, RegisterPerIP, RefreshPerIP}` (password reset and OAuth limits added with M6)
- `OAuth{GitHub{...}, Google{...}}`
- `TrustedProxies`
- `Audit` sink, `Mailer`, stores

## 9. HTTP endpoints (default prefix `/auth`, configurable)

| Method | Path | Strategy | Description |
|--------|------|----------|-------------|
| POST | `/register` | both (managed mode) | Create account (not with passwords off, nor `/login` and `/password/*`) |
| POST | `/login` | both | Email + password login |
| POST | `/logout` | both | Invalidate session / revoke refresh token |
| POST | `/logout-all` | both | Invalidate all sessions/tokens of the user |
| POST | `/refresh` | JWT | Exchange refresh token for new access token |
| GET | `/me` | both | Current identity, roles and permissions |
| GET | `/.well-known/jwks.json` | JWT | Public keys for verifying access tokens (served at the root, outside the `/auth` prefix) |
| GET | `/oauth/{provider}/login` | both | Start OAuth flow |
| GET | `/oauth/{provider}/callback` | both | OAuth callback |
| POST | `/password/forgot` | both | Request reset |
| POST | `/password/reset` | both | Complete reset |
| POST | `/magic-link` | both | Request a sign-in link |
| POST | `/magic-link/verify` | both | Sign in with a link token |
| POST | `/passkeys/register/begin`, `/passkeys/register/finish` | both | Add a passkey (signed in) |
| POST | `/passkeys/login/begin`, `/passkeys/login/finish` | both | Sign in with a passkey |
| GET | `/passkeys` | both | List your passkeys (signed in) |
| DELETE | `/passkeys/{id}` | both | Delete one of your passkeys (signed in) |

## 10. Data model (managed mode, indicative)

- `users(id, email, password_hash, created_at, updated_at, disabled_at)`
- `user_roles(user_id, role)` (role → permissions is defined in code, D15)
- `oauth_identities(id, user_id, provider, provider_user_id, created_at)`
- `sessions(id_hash, user_id, created_at, expires_at, last_seen_at, user_agent, ip)`
- `refresh_tokens(id_hash, user_id, created_at, expires_at, revoked_at, user_agent, ip)`
- `password_reset_tokens(id_hash, user_id, created_at, expires_at, used_at)`
- `passkeys(id, user_id, data, created_at, last_used_at)` (M8; `id` is the WebAuthn credential ID, `data` the verifier's credential record)

Migrations are shipped as plain SQL files, usable with any migration tool.

## 11. Non-functional requirements

- **NFR-1** Idiomatic Go: `context.Context` everywhere, errors wrapped with sentinel types, no global state.
- **NFR-2** Semantic versioning; stable public API from v1.0.
- **NFR-3** Test coverage on the core and on security-critical paths; contract tests shared by all store implementations (the same test suite must pass for Postgres, Redis and memory).
- **NFR-4** Integration tests with real Postgres/Redis (e.g. testcontainers).
- **NFR-5** Observability hooks: structured logging via `slog`; optional metrics/tracing hooks (post-v1).
- **NFR-6** Documentation: README, godoc, and runnable examples for net/http, chi, gin and echo.

## 12. Testing strategy

- Unit tests for services with in-memory stores.
- Store contract test suite reused across implementations.
- HTTP-level tests per adapter.
- Security tests: JWT tampering, algorithm confusion, expired/revoked tokens, CSRF, enumeration timing, rate-limit enforcement, OAuth `state` mismatch.
- Fuzzing for token/cookie parsing.

## 13. Milestones

1. **M1 Core:** config, ports, memory stores, password hashing, managed-mode register/login.
2. **M2 Strategies:** cookie sessions and JWT + refresh, middleware, `net/http` handlers.
3. **M3 RBAC:** roles, permissions, middleware, `Can` API.
4. **M4 Persistence:** Postgres and Redis implementations, migrations, contract tests.
5. **M5 Hardening:** rate limiting (memory + Redis), audit logging (`AuditSink` + slog), CSRF, security tests.
6. **M6 Email tokens:** password reset and magic link, `Mailer` interface, single-use token stores.
7. **M7 OAuth:** GitHub, Google, provider interface.
8. **M8 Passkeys:** WebAuthn registration and login, nested module.
9. **M9 Adapters and docs:** gin adapter, tested examples for net/http, chi, gin and echo, documentation, v1.0 release preparation (tagging is the maintainer's step, see docs/RELEASING.md).
10. **M10 Standalone server (post-v1, D14):** `cmd/go-auth-kit-server` in its own module: environment configuration, Postgres/Redis wiring, CORS, Dockerfile, OpenAPI description of the HTTP API.

## 14. Open questions

- License.
- Who sends the reset email: `Mailer` interface only, or a reference SMTP implementation?
- Transport for JWT: `Authorization` header only, or also an optional HttpOnly cookie for browser clients?
- Does external-identity mode support password reset, or only OAuth and session/token issuance?
- Should refresh-token rotation be an optional flag after v1?
