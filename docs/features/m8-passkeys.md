# M8 Passkeys

Objective: opt-in WebAuthn passkeys. A signed-in user registers passkeys, and anyone signs in with one (discoverable credentials). The WebAuthn library lives in a nested module (PRODUCT_SPEC.md §6.9, FR-40, FR-41, D17, M8).
Branch: `feat/m8-passkeys` (from `feat/m7-oauth`). Test runner: `go test -race ./...` in each module, with Postgres and Redis from `compose.yaml`. Delivery: local commits only, no push.

## Scope

In scope:

- **The core port.** `PasskeyCeremony` is the WebAuthn verification step, implemented by a nested module `go-auth-kit/passkey` with `github.com/go-webauthn/webauthn` v0.18.2 (2026-09-19, go 1.26.0).
- **The store port.** `PasskeyStore`, with memory and Postgres adapters and a `storetest` contract suite.
- **Endpoints.** Registration and login, plus listing and deleting one's own passkeys.
- **Policy.** Rate limit, audit events, and removal of all passkeys on password reset.

Non-goals:

- Passkeys as a second factor (MFA), conditional UI (autofill) mediation, attestation and metadata (MDS) checks, and renaming passkeys.
- A Redis passkey store. Passkeys are durable data, like OAuth identities.
- Sign-up with a passkey. A passkey is added to an existing, signed-in account.

## Specs

- S1 (FR-40) "Opt-in WebAuthn passkeys: a signed-in user can register passkeys, and a user can sign in with one (discoverable credentials), issuing a session or tokens per the configured strategy."
- S2 (FR-41) "Passkey support lives in its own nested module, so the core does not depend on a WebAuthn library."
- S3 (D17) User, 2026-11-08: "me gustaría también que se pudiera la osoivkifad de passkey y magiclink todo según seleccione y active quien use el kit" (sic). A method that is not configured has no endpoints.
- S4 (FR-30, FR-35, FR-37) The endpoints are rate limited, the flows are audited, and no challenge or credential secret is ever logged.

## Decisions (approved 2026-11-11)

### Architecture

- P1. The core owns the flow and the library only verifies, as with OAuth (M7). The core keeps HTTP, storage, ceremony state, limits, events and sign-in, and the nested module is small. The core port is:
  - `BeginRegistration(ctx, PasskeyUser, existing []Passkey) (options json.RawMessage, state []byte, err error)`
  - `FinishRegistration(ctx, PasskeyUser, existing []Passkey, state, response []byte) (Passkey, error)`
  - `BeginLogin(ctx) (options json.RawMessage, state []byte, err error)`
  - `FinishLogin(ctx, state, response []byte, lookup func(userHandle []byte) (userID string, passkeys []Passkey, err error)) (userID string, used Passkey, err error)`
  - `PasskeyUser` holds `ID`, `Email` and `Handle`. The handle is the WebAuthn user handle: the user ID's bytes, opaque, never the email.
  - `state` is the library's session data, opaque to the core.
  - `passkey.New(passkey.Config{RPID, RPDisplayName, RPOrigins})` returns the ceremony.
- P2. Ceremony state reuses one-time tokens. `OneTimeToken` gains an optional `Data []byte` field: in memory, in Redis, and in Postgres through migration `0004`, which adds a nullable `data bytea` column, so existing rows keep working.
  - **Begin** returns `{"session": <random token>, "options": <PublicKeyCredential*Options>}`. The token is stored hashed, with purpose `passkey_register` (holding the user ID) or `passkey_login`, the state in `Data`, and a 5-minute lifetime.
  - **Finish** takes `{"session", "credential"}` and consumes the session once.
  - **Registration** also requires the signed-in user to be the one who began it.

### Storage and policy

- P3. `PasskeyStore` (core port):
  - `Create(ctx, Passkey) error` returns `ErrPasskeyExists` for a duplicate credential ID.
  - `ListForUser(ctx, userID) ([]Passkey, error)`.
  - `Update(ctx, Passkey) error` stores `Data` and `LastUsedAt`, which change on every login (the signature counter).
  - `Delete(ctx, userID, id) error` returns `ErrPasskeyNotFound` when the user has no such passkey.
  - `DeleteAllForUser(ctx, userID) error`.
  - `Passkey` holds `ID []byte` (the credential ID), `UserID`, `Data []byte` (the library's credential record, opaque to the core), `CreatedAt` and `LastUsedAt`.
  - Postgres: migration `0004`, table `goauth_passkeys`, primary key `id`, with an index on `user_id`.
- P4. Security policy:
  - User verification required (a PIN or biometric, since the passkey is the only factor), and discoverable credentials required.
  - A login whose signature counter goes backwards (a possible cloned authenticator) is refused, and logged at Warn.
  - A disabled account cannot register or sign in.
  - At most 5 passkeys per user.
  - **A password reset deletes every passkey of the user,** for the same reason as OAuth links (D18): whoever registered the email first could otherwise keep a passkey after the owner recovers the account.
- P5. Configuration. `Config.Passkeys PasskeyConfig{Ceremony PasskeyCeremony}` plus `Config.PasskeyStore`. Passkeys are on when `Ceremony` is set, which also requires `PasskeyStore` and `OneTimeTokens`. With passkeys off there are no endpoints.

### Endpoints, limits and events

- P6. Endpoints. All bodies are JSON. Every endpoint except login is signed in.
  - `POST /passkeys/register/begin` and `/passkeys/register/finish` (the finish answers `201 {"id"}`).
  - `POST /passkeys/login/begin` and `/passkeys/login/finish`. The finish signs in like `/login`.
  - `GET /passkeys` answers `{"passkeys": [{id, created_at, last_used_at}]}`, oldest first; `last_used_at` is null until the first sign-in.
  - `DELETE /passkeys/{id}` answers `204`.
  - The `id` is base64url.
  - Errors: `400 invalid_session` (unknown, used, expired, or begun by another user), `400 invalid_passkey` (verification failed), `403 account_disabled` (registration), `409 passkey_limit`, `409 passkey_exists` (the credential ID is registered already), `401 invalid_credentials` (login: unknown passkey, disabled account or failed verification, all with the same answer), `404 not_found` (delete).
- P7. Rate limit: `RateLimits.PasskeyPerIP` defaults to 14 per minute, for every `/passkeys` endpoint together.
- P8. Events:
  - `login.success` and `login.failure` with `method: passkey`.
  - New `passkey.register` and `passkey.delete` events, with the outcome.
  - `token.revoke` is unchanged on reset.
  - Challenges, session tokens and credential data are never logged.

## Seams under test

| Seam | Catches | Misses |
|------|---------|--------|
| `storetest.TestPasskeyStore` and the extended `TestOneTimeTokenStore` (`Data`) against memory, Postgres and Redis | Duplicate ID, per-user isolation, update, delete ownership, `Data` round trip | — |
| `a.Handler()` via `httptest`, with a fake `PasskeyCeremony` and both strategies | Session single use and expiry, registration bound to its user, the limit of 5, login, disabled accounts, reset removing passkeys, list and delete ownership, rate limit, events, endpoints absent when off | Real WebAuthn verification |
| `passkey` module against a software authenticator in the tests (ES256, `none` attestation) | Real registration and login through `go-webauthn`, user verification required, wrong origin or RP ID, wrong challenge, counter going backwards | Real browsers and hardware |
| `goauth.New` | Missing stores | — |
| Leak guard (E10), extended | Session tokens, challenges and credential data never in events or logs | — |

## Tasks

- [x] T1 S1: `OneTimeToken.Data` (memory, Redis, Postgres `0004`), plus the `PasskeyStore` port, contract suite and memory store.
- [x] T2 S1 S3 S4: core flow with a fake ceremony: config, endpoints, P4 policy, reset, limit, events.
- [x] T3 S2: `go-auth-kit/passkey` nested module over `go-webauthn`, tested with a software authenticator.
- [x] T4 S1: Postgres `PasskeyStore` (migration `0004`).
- [x] T5: README, example, leak guard extension, PRODUCT_SPEC.

## Log

- L1 (2026-11-11) User, on starting M8 after the M7 review fixes: "dale".
- L2 (2026-11-11) Route: all tasks inline; one dependent chain, no writer trigger. Checked the `go-webauthn` v0.18.2 API: `BeginRegistration`/`FinishRegistration`, `BeginDiscoverableLogin`/`FinishPasskeyLogin` with a `DiscoverableUserHandler`, and `SessionData` (JSON-serializable).
- L3 (2026-11-11) User, approving the design: "limita a máximo 5 passkeys por usuario; lod emas si lo apruebo" (sic). P4 limit changed from 10 to 5.
- L4 (2026-11-11) T1 done (d1169c1): RED on the extended `TestOneTimeTokenStore` (Redis, Postgres: `Data` lost), GREEN after `data` in the Redis hash and migration `0004` (which also creates `goauth_passkeys`). `TestPasskeyStore` RED (build), GREEN on memory. Mutations on the memory passkey store all killed.
- L5 (2026-11-11) T2: RED (build), GREEN on the first run. Decisions while implementing:
  - The ceremony signals verification failures with `ErrInvalidPasskey` and a counter that did not increase with `ErrPasskeyCloned`; other errors answer 500.
  - Login trusts only the store: the passkey that signs in is the one the lookup returned for that user, with only `Data` taken from the ceremony. A ceremony returning anything else is a 500 (`TestPasskey_CeremonyResultChecked`).
  - `PasskeyStore` set with passkeys off still makes a reset remove passkeys, so turning passkeys back on does not revive a squatter's passkey.
  - The limit of 5 is checked at begin and again at finish. Two finishes of the same user racing can still pass it; each needs its own verified authenticator response and a rate-limited session, so this is accepted rather than adding a store-level count.
  - Mutations: all killed after the ceremony-result and reset-when-off tests; a redundant `LastUsedAt` reset was removed.
- L6 (2026-11-11) T3: `passkey` module, RED (no package), GREEN with a software authenticator (ES256, `none` attestation) covering registration and discoverable login, wrong origin and RP ID, missing user verification, another ceremony's challenge, another user's ceremony, another key, unknown credential and handle, lookup failures kept apart from verification failures, a replayed counter (`ErrPasskeyCloned`) and a counter that stays at zero (synced passkeys, allowed). Mutations all killed after a two-passkey lookup was added; the module no longer sets `UserID`, which the core owns.
- L7 (2026-11-11) govulncheck in every module now reports GO-2026-6859 (`net/http` `MaxBytesReader` header race, fixed in go1.27.4) against the local go1.27.3 toolchain. It is in the standard library, reached by `decodeJSON` in the core too; the fix is building with go1.27.4 or later. Not a code change.
- L8 (2026-11-11) T4 done (f5c07af): Postgres `PasskeyStore` passes `TestPasskeyStore`; owner and order mutations killed.
- L9 (2026-11-11) T5: the module now keeps only the text of go-webauthn errors, because their debug info holds the expected and received challenges (RED with `%w`, GREEN with the text). `TestNoPasskeySecretsInAuditEventsOrLogs` covers sessions, challenges and tokens in both strategies, and fails when a session or the options are logged. README (Passkeys section, rate limit, events, storage), PRODUCT_SPEC (D19, FR-35, endpoints, data model) updated. Final checks: tests with `-race` green in core, oauth, passkey, postgres and redis; golangci-lint and gosec 0 in all five; govulncheck reports only GO-2026-6859 of the local go1.27.3 standard library (L7).
- L10 (2026-11-11) `/code-review high` on `bb36ec6..263bf46`: 9 findings, all confirmed. User: "dale" (apply all nine).
  1. A JWT access token outlived a reset and could still register a passkey; pending registrations survived. Fix: registration needs a credential issued at or after the account's `UpdatedAt` (session `CreatedAt` or token `iat`, kept in an unexported `Identity.issuedAt`), else `401 unauthenticated` (`stale_credentials`); the reset deletes `passkey_register` sessions.
  2. A reset racing `register/finish` could leave a passkey. Fix: the session holds a fingerprint of the password hash, checked at finish; after `Create` the user is reloaded and, if the hash changed or the account was disabled, the passkey is deleted (`invalid_session`).
  3. A malformed user handle reached `GetByID` and answered 500. Fix: empty, over 64 bytes, invalid UTF-8 or NUL is an unknown passkey.
  4. Concurrent sign-ins could move the counter back. Fix: `PasskeyStore.Update(ctx, p, prevData)` is a compare-and-swap (memory, Postgres `AND data = $5`, contract tests including 8 concurrent updates); the loser answers 401.
  5. One undecodable credential locked the user out. Fix: the module skips it with a Warn (`passkey.Config.Logger`).
  6. `login.failure` now names the account when the handle found one (clone, disabled).
  7. Failed deletions emit `passkey.delete` failure, `reason: not_found`.
  8. README shows `PublicKeyCredential.parseCreationOptionsFromJSON` / `parseRequestOptionsFromJSON`.
  9. The module no longer re-checks ownership; it returns the ID and Data, and the core's `findPasskey` is the only check.
  Evidence: each fix reverted by mutation is caught (stale check, iat from JWT and session, reset purpose, fingerprint, post-create recheck, handle UTF-8/NUL, CAS in core, memory and Postgres, audit account, delete audit, corrupt skip). Two guards are redundant by design and kept: the 64-byte handle cap (the lookup misses anyway) and, before its direct test, the reset's purpose deletion (the fingerprint already voids those sessions). Limit: JWT `iat` has whole seconds, so `UpdatedAt` is compared truncated to the second; a token issued in the same second as a reset, before it, is still accepted (a window under one second). Comparing exactly would instead refuse every token issued in the second after a reset or a login rehash.
