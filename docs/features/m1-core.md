# M1 Core

Objective: config, ports, in-memory stores, password hashing and managed-mode register/login (PRODUCT_SPEC.md §13, M1).
Branch: `main` (no commits yet). Test runner: `go test ./...`. Delivery: commits only when the user asks.

## Scope

In scope:

- `goauth.New(Config)` with validation and secure defaults.
- Ports needed by M1: `UserStore`, `PasswordHasher`.
- In-memory `UserStore` (`store/memory`) and a reusable `UserStore` contract test suite (NFR-3).
- bcrypt `PasswordHasher` (D8, §7.3).
- Managed-mode `Register` and `Login` as Go methods (no HTTP yet).

Non-goals (later milestones): HTTP handlers and middleware (M2), sessions/JWT (M2), RBAC (M3), Postgres/Redis (M4), rate limiting, audit and CSRF (M5), OAuth and password reset (M6), external-identity mode (`UserProvider`).

## Specs

- S1 (FR-13) "Managed mode: the module provides registration, login by email + password, password hashing and a users store."
- S2 (§7.3) "bcrypt with configurable cost (proposed default: 12)."
- S3 (§7.3) "bcrypt truncates input at 72 bytes: reject longer passwords (or pre-hash, to be decided) instead of silently truncating." Decision: reject (README: "Inputs above bcrypt's 72-byte limit are rejected.").
- S4 (§7.3) "Hasher behind a `PasswordHasher` interface to allow migration (e.g. to argon2id) without breaking the module. Support transparent rehash on login when cost changes."
- S5 (§7.3) "Basic password policy hook (minimum length, optional breach-check callback)."
- S6 (SR-4) "Login responses and timing must not reveal whether an account exists (generic error, dummy hash comparison for unknown users)."
- S7 (NFR-1) "Idiomatic Go: `context.Context` everywhere, errors wrapped with sentinel types, no global state."
- S8 (NFR-3) "contract tests shared by all store implementations (the same test suite must pass for Postgres, Redis and memory)."
- S9 (§8.1) "The core packages must not import any web framework or database driver."
- S10 (G2) "Secure defaults: the default configuration should be safe to run in production."

Assumptions (implemented; revisit if wrong):

- A1. Public types and ports live in the root package `goauth`, as the README quickstart shows (`goauth.Config{Users: postgres.NewUserStore(db)}`); helpers that are not part of the contract go in `internal/`.
- A2. Emails are trimmed and lower-cased before storage and lookup.
- A3. Login of a disabled user returns the same generic error as wrong credentials.
- A4. Registering an email that already exists returns `ErrEmailTaken`. Register enumeration is not covered by SR-4; revisit with rate limiting in M5.

## Seams under test (confirmed 2026-11-05)

| Seam | Catches | Misses |
|------|---------|--------|
| `goauth.New(Config)` | Missing stores, invalid bcrypt cost, unsafe defaults | Runtime behavior |
| `Auth.Register` / `Auth.Login` | Whole managed flow end to end with memory store and real bcrypt (low cost in tests): policy, 72-byte limit, duplicates, generic errors, disabled users, rehash on cost change | Timing equality (only that the dummy hash path runs) |
| `UserStore` contract suite (`storetest`) | Any adapter violating the port (unique email, not-found error, updates) | Adapter-specific failures (connections, migrations) |
| `PasswordHasher` bcrypt adapter | Hash/verify, 72-byte rejection, `NeedsRehash` | Integration with login |

## Tasks

- [x] T1 S7 S9 S10: `go.mod`, root package, `Config`, `New` validation and defaults. Route: inline.
- [x] T2 S2 S3 S4: bcrypt `PasswordHasher`. Route: inline.
- [x] T3 S1 S8: `UserStore` port, contract suite, memory adapter. Route: inline.
- [x] T4 S1 S3 S5: `Register`. Route: inline.
- [x] T5 S1 S4 S6: `Login` with dummy hash and transparent rehash. Route: inline.

## Log

- L1 (2026-11-05) User: "Vamos a empezar con este proyecto" / "Dale ahora".
- L2 (2026-11-05) Minimum Go raised from 1.22 to 1.26: `golang.org/x/crypto@v0.58.0` declares `go 1.26.0`; Go supports 1.26 and 1.27 (D10).
- L3 (2026-11-05) Route: all tasks inline; no writer trigger (single dependent chain, no parallel units).
- L4 (2026-11-05) User confirmed the four seams: "Dale".
- L5 (2026-11-05) T2 RED (package missing) → GREEN. Mutation: removing the 72-byte guard in `Verify` makes `TestBcryptHasher_VerifyDoesNotTruncate` fail, because `bcrypt.CompareHashAndPassword` accepts "72 bytes + suffix" as a match. The guard is required.
- L6 (2026-11-05) T3 RED (package missing) → GREEN with `go test -race ./...`, including concurrent duplicate creates.
- L7 (2026-11-05) T1/T4/T5 RED (`undefined: goauth.Config`) → GREEN. Mutations (no dummy compare, disabled accounts allowed, no rehash) each make the suite fail.
- L8 (2026-11-05) Known gap: a failed rehash write during login is swallowed silently (login still succeeds). It is to be reported through the AuditSink in M5 (TODO in `auth.go`).
- L9 (2026-11-05) RED was observed per seam (one cycle per task), not per individual test.
- L10 (2026-11-05) Tooling installed globally with `go install` (not as `tool` deps, which would add requirements for consumers): golangci-lint 2.15.0, gosec, govulncheck. Results: lint 4 → 0 issues; gosec 0; govulncheck 0 affecting (GO-2026-5932 in unused `x/crypto/openpgp`, fix only in an unreleased pseudo-version).
- L11 (2026-11-05) `/code-review high`: 10 findings, verified against the code.
  - Fixed (RED → GREEN, each checked by mutation where security-relevant):
    - #2: an unusable stored hash returns `ErrInvalidCredentials`, with a dummy compare.
    - #4: the contract covers `DisabledAt` and checks that updates leave other fields alone.
    - #5: `UpdatePasswordHash` is a compare-and-swap on the old hash (`ErrPasswordHashChanged`).
    - #6: a duplicate ID is rejected.
    - #7: the 72-byte limit is owned by the hasher.
    - #10: `PasswordHasher` takes `context.Context`.
  - Advisories, not fixed:
    - #1: the dummy hash uses the current cost, so there is a timing gap only for users not yet rehashed after a cost change. Documented limitation.
    - #3: cross-algorithm migration needs a multi-hasher verifier; future work, out of M1.
    - #8: typed-nil interfaces in `Config`. Common Go behavior; not worth reflection.
    - #9: Unicode normalization of passwords. Open decision (needs `golang.org/x/text`, and changing it later invalidates stored hashes).
- L12 (2026-11-06) User approved #9: "si hazlo ahora". Passwords are NFKC-normalized at the start of `Register` and `Login`, before length checks and hashing (D12). RED: the composed and decomposed forms of "contraseña1" did not match, and a 7-character password made of 8 code points passed `MinLength` 8. Both are GREEN now. New dependency `golang.org/x/text v0.43.0` (`go 1.26.0`, no change to the minimum version). Emails are not Unicode-normalized; out of scope.
