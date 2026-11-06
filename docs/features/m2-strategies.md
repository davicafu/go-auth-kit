# M2 Strategies

Objective: cookie sessions and JWT (RS256) access + refresh tokens behind one `Authenticate` middleware, plus the `net/http` handlers (PRODUCT_SPEC.md §13, M2).
Branch: `feat/m2-strategies` (from `feat/m1-core`). Test runner: `go test -race ./...`. Delivery: local commits only, no push.

## Scope

In scope:

- `Strategy` in `Config`: `StrategyCookie` or `StrategyJWT`.
- Ports `SessionStore` and `RefreshTokenStore`, with memory adapters and contract suites.
- RS256 signing and verification with `kid`, and the JWKS endpoint.
- `a.Authenticate` middleware and `goauth.FromContext`.
- `a.Handler()` serving `/register`, `/login`, `/logout`, `/logout-all`, `/refresh` and `/me`, plus `a.JWKSHandler()`.
- CSRF protection for cookie sessions.

Non-goals (later milestones):

- RBAC and roles in tokens (M3): `Identity` has no roles yet.
- Postgres and Redis (M4).
- Rate limiting, audit, trusted proxies and client-IP resolution (M5). M2 records `RemoteAddr` and `User-Agent` as metadata only.
- OAuth and password reset (M6), adapters (M7).
- JWT in cookies: the open question stays open, so access tokens go in the header only.

## Specs

- S1 (FR-1) "The strategy is chosen at construction time: `StrategyCookie` or `StrategyJWT`."
- S2 (FR-2) "Application code uses the same middleware (`Authenticate`) and the same identity accessor (`goauth.FromContext(ctx)`) regardless of strategy."
- S3 (FR-3) "Session IDs are random (256-bit, `crypto/rand`) and stored hashed server-side."
- S4 (FR-4) "Cookie attributes: `HttpOnly`, `Secure`, `SameSite=Lax` by default; name, domain, path and TTL configurable."
- S5 (FR-5) "Session expiry: absolute TTL plus optional idle timeout."
- S6 (FR-6) "CSRF protection for state-changing requests (Origin/Referer check and/or double-submit token)."
- S7 (FR-7) "Logout invalidates the session server-side. 'Logout everywhere' invalidates all sessions of a user."
- S8 (FR-8) "Access token: JWT signed with RS256 (D13), short TTL (proposed default 15 min), carries subject, roles and issuer/audience claims, and a `kid` header naming the signing key."
- S9 (FR-8b) "Public keys are published as a JWKS at `GET /.well-known/jwks.json`. Key rotation: a new key signs new tokens while old public keys stay in the JWKS until every token they signed has expired."
- S10 (FR-9) "Refresh token: opaque random value, stored hashed, with a **fixed expiry** (proposed default 30 days)."
- S11 (FR-10) "Refresh tokens are **revocable**: individually, per device/session, or all for a user."
- S12 (FR-11) "`POST /refresh` exchanges a valid refresh token for a new access token. The refresh token is **not rotated**."
- S13 (SR-2) "Session IDs, refresh tokens and reset tokens are stored hashed (SHA-256 is sufficient for high-entropy random tokens)."
- S14 (SR-5) "The JWT verifier pins the allowed algorithm (RS256) and validates `exp`, `nbf`, `iss`, `aud`. `alg: none` and HMAC algorithms are never accepted."
- S15 (SR-6) "Secure defaults on startup: refuse to start without a signing key, or with an RSA key shorter than 2048 bits."
- S16 (§9) Endpoints `/register`, `/login`, `/logout`, `/logout-all`, `/refresh`, `/me` under the default prefix `/auth`, and `/.well-known/jwks.json`.

Decisions (approved 2026-11-06: "por ahora esas me valen"):

- A1. JWT library: `github.com/golang-jwt/jwt/v5` (v5.3.1, `go 1.21`, no dependencies), instead of hand-written JWS ("never roll your own crypto").
- A2. CSRF uses the standard library's `http.CrossOriginProtection` (Go ≥ 1.25: `Sec-Fetch-Site`, with an `Origin`-to-`Host` fallback), configurable trusted origins. No double-submit token.
- A3. `/register` creates the account and returns `201`. It does not log the user in; the client calls `/login`.
- A4. Request bodies are JSON, limited to 64 KiB. Errors are JSON `{"error": "<code>"}` with `400` (invalid input), `401` (invalid credentials or not authenticated), `409` (email taken) and `415` (not JSON).
- A5. JWT login returns `{"access_token", "token_type": "Bearer", "expires_in", "refresh_token"}`. `/logout` revokes the refresh token sent in the body; the access token stays valid until it expires (stateless). `/logout-all` revokes every refresh token of the user.
- A6. `Config.Now func() time.Time` (optional, default `time.Now`) to make expiry testable through the public interface.
- A7. With idle timeout enabled, `last_seen_at` is written at most once per minute per session, to avoid one store write per request.
- A8. `a.Handler()` is mounted with `http.StripPrefix("/auth", ...)` by the caller, as the README shows with `/auth/`. The JWKS has its own handler, because it is served at the root.

## Seams under test (confirmed 2026-11-06)

| Seam | Catches | Misses |
|------|---------|--------|
| `a.Handler()` via `httptest`, per strategy | Full HTTP flows: register → login → me → logout, logout-all, refresh, status codes, JSON shapes, cookie flags, CSRF rejection, body limits | Store-specific failures |
| `a.Authenticate` + `goauth.FromContext` | The same identity under both strategies; rejection of expired, revoked, tampered, `alg: none`, HS256-with-public-key, unknown `kid`, wrong `iss`/`aud`, idle and absolute session expiry | How tokens are issued (covered by the handler seam) |
| `a.JWKSHandler()` | The published keys verify tokens the module issued, and old keys stay published | Client caching behaviour |
| `goauth.New(Config)` for strategies | Missing or weak RSA key (< 2048), missing stores for the chosen strategy, invalid TTLs | Runtime behaviour |
| `SessionStore` / `RefreshTokenStore` contract suites | Any adapter violating the ports (lookup by hash, expiry data round-trip, revoke one, revoke all of a user) | Adapter-specific failures |

## Tasks

- [x] T1 S1 S15: `Strategy`, JWT and cookie config, `New` validation. Route: inline.
- [x] T2 S3 S10 S11 S13: `SessionStore` and `RefreshTokenStore` ports, contract suites, memory adapters. Route: inline.
- [x] T3 S8 S9 S14: RS256 signer and verifier with `kid`, JWKS handler. Route: inline.
- [x] T4 S2 S5: `Authenticate` and `FromContext` for both strategies. Route: inline.
- [x] T5 S4 S6 S7 S12 S16: `Handler()` endpoints and CSRF. Route: inline.
- [x] T6: README quickstart and docs aligned with the implemented API. Route: inline.

## Log

- L1 (2026-11-06) User: "dejalo por ahora solo comiteado enlocal y continua con m2".
- L2 (2026-11-06) Verified: `net/http.CrossOriginProtection` exists in Go 1.26 (`go doc`); `github.com/golang-jwt/jwt/v5@v5.3.1` declares `go 1.21`.
- L3 (2026-11-06) Route: all tasks inline; tasks form one dependent chain, so there is no writer trigger.
- L4 (2026-11-06) User approved the seams and A1–A8: "por ahora esas me valen".
- L5 (2026-11-06) T2: RED (undefined ports) → GREEN with `-race`. `UserStore.GetByID` added to the port and the contract suite, because refresh and sessions must re-check that the user exists and is enabled.
- L6 (2026-11-06) T1/T3/T4/T5: RED (`undefined: goauth.Strategy`) → GREEN. The M1 tests now set `Strategy`, so the invalid-config cases still fail for the reason they name.
- L7 (2026-11-06) Mutations, each failing the named test: no CSRF in Authenticate, no idle timeout, sessions ignore disabled users, refresh ignores disabled users, refresh ignores expiry, login keeps the old session (fixation), no `aud` check, `exp` optional, `sub` optional.
- L8 (2026-11-06) Added `Config.Logger` (default `slog.Default()`). It closes the M1 gaps: the unusable-hash and rehash failures are now logged instead of dropped. Internal errors return a generic 500 and are logged server-side.
- L9 (2026-11-06) Tools: golangci-lint 0 issues; gosec 0 (one documented `#nosec G124`: Secure is configurable, on by default); govulncheck 0 affecting.
- L10 (2026-11-06) Live check: a demo server built against the local module, exercised with curl (register 201, login, protected 200, no token 401, bad password 401, refresh 200, logout 204, refresh after logout 401, JWKS RS256).
- L11 (2026-11-06) T6: README quickstart split into "works today" (mirrored by the compiled `Example` in `example_test.go`) and "target API" with the corrected field names (`RefreshTokens`, `JWT.Issuer`, `JWT.Audience`, `http.StripPrefix`, `JWKSHandler`).
- L12 (2026-11-06) `/code-review high 7ca2e4f..HEAD`: 10 findings, verified against the code.
  - Fixed. Each had a RED test first, and each RED was observed:
    - #1: an idle timeout under 1 minute now touches every `IdleTimeout/2`.
    - #2: the default clock is UTC again (a regression from M1).
    - #4: an invalid cookie name, path or domain is rejected in `New`.
    - #6: the User-Agent is truncated to valid UTF-8.
    - #8: a nil RSA modulus returns `ErrInvalidConfig` instead of panicking.
    - #9: the dummy hash is computed after validation.
    - #10: CSRF 403 responses carry `Cache-Control: no-store`.
  - Documented: #3, key rotation in three steps (publish the new key, wait for the JWKS cache, then sign), in `JWTConfig.VerificationKeys`; #5, the memory adapter never purges entries.
  - Not changed: #7, two store reads per cookie request. Deliberate, so disabling a user takes effect on the next request; revisit with caching if M4 benchmarks show it matters.
