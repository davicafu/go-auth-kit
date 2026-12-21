# M6 Email tokens

Objective: opt-in password reset and magic-link login, both built on single-use tokens delivered through an app-supplied `Mailer` (PRODUCT_SPEC.md §6.7, §6.7b, D17, M6).
Branch: `feat/m6-email-tokens` (from `feat/m5-hardening`). Test runner: `go test -race ./...` in each module, with Postgres and Redis from `compose.yaml`. Delivery: local commits only, no push.

## Scope

In scope:

- `Mailer` port and `OneTimeTokenStore` port, with memory, Postgres and Redis adapters and a `storetest` contract suite.
- Password reset: `POST /password/forgot`, `POST /password/reset`, and the matching Go API.
- Magic link: `POST /magic-link`, `POST /magic-link/verify`, and the matching Go API.
- Rate limits and audit events for both flows.

Non-goals (later milestones or out of scope):

- OAuth (M7), passkeys (M8).
- A reference SMTP mailer: the app sends the email (spec open question, resolved by F1).
- Sign-up through a magic link: links are only sent to existing accounts.
- External-identity mode (FR-14), which the core does not implement yet.
- Changing a password while signed in (`password.changed`).

## Specs

- S1 (FR-25) "`forgot` accepts an email and always responds the same way, whether or not the account exists."
- S2 (FR-26) "Reset tokens are random, stored hashed, single-use and short-lived (proposed default 30 min)."
- S3 (FR-27) "Delivery goes through a `Mailer` (or `ResetNotifier`) interface supplied by the service. The module does not send email itself."
- S4 (FR-28) "Completing a reset revokes existing sessions/refresh tokens."
- S5 (FR-38) Opt-in passwordless login: `POST /magic-link` accepts an email and always responds the same way; an existing, enabled account receives a single-use, short-lived link through the `Mailer`.
- S6 (FR-39) The link is consumed by `POST /magic-link/verify`, which signs the user in with the configured strategy. Tokens are random, stored hashed and single-use.
- S7 (D17) User, 2026-11-08: "me gustaría también que se pudiera la osoivkifad de passkey y magiclink todo según seleccione y active quien use el kit" (sic). A method that is not configured has no endpoints.
- S8 (FR-30/FR-32/FR-35) Forgot/reset are rate limited; events `password.reset.requested`, `password.reset.completed`, `token.revoke`.

Decisions (approved 2026-11-08: "su dake" (sic)):

- F1. `Mailer{Send(ctx, Email) error}` with `Email{To, Kind, URL string, ExpiresAt time.Time}`; `Kind` is `EmailPasswordReset` or `EmailMagicLink`. The app renders and sends the message, so it owns templates, language and provider. One method with a kind, rather than one method per email, so later emails (for example verification) do not break existing mailers.
- F2. `OneTimeTokenStore{Create(ctx, OneTimeToken) error; Consume(ctx, idHash, purpose string, now time.Time) (OneTimeToken, error); DeleteAllForUser(ctx, userID, purpose string) error}`, with `OneTimeToken{IDHash, Purpose, UserID, CreatedAt, ExpiresAt}`. `Consume` deletes and returns the token in one atomic step, so two concurrent uses cannot both succeed; an expired, missing or wrong-purpose token is `ErrTokenNotFound`. Adapters: memory, Postgres (migration `0002`, table `goauth_one_time_tokens`) and Redis (keys expire at `ExpiresAt`).
- F3. Opt-in. Each feature is on when its config is set and off otherwise, with no endpoints:
  - `Config.PasswordReset{URL string, TTL time.Duration}` (TTL default 30 min).
  - `Config.MagicLink{URL string, TTL time.Duration}` (TTL default 15 min).
  - Either one requires `Config.Mailer` and `Config.OneTimeTokens`; `New` fails otherwise. `URL` must be an absolute `https` URL (`http` only for `localhost`).
- F4. The link is `URL?token=<token>`, pointing at the app's own page, which then POSTs the token to go-auth-kit. go-auth-kit never consumes a token on a `GET`, because mail scanners and link previews open links automatically and would use up a single-use token.
- F5. `POST /password/forgot` and `POST /magic-link` always answer `202 Accepted` with an empty body, for valid and invalid emails alike. The lookup, token creation and `Mailer.Send` run in the background, so the response time does not reveal whether the account exists. Background work is bounded to 16 concurrent sends; when full, the request is dropped and logged at Warn rather than queued without limit. Send failures are logged at Error. The Go API (`a.RequestPasswordReset`, `a.RequestMagicLink`) is synchronous and returns errors, for apps that build their own flow.
- F6. `POST /password/reset {token, password}`: applies the password policy first (a weak password does not use up the token), then consumes the token, stores the new hash, deletes the user's other reset tokens, and revokes every session and refresh token (FR-28). Answers `204`; it does not sign the user in. A disabled account cannot reset. Errors: `400 invalid_token` and the existing password errors.
- F7. `POST /magic-link/verify {token}`: consumes the token and signs in like `/login` (cookie session or JWT pair, roles loaded the same way). A disabled account is refused with `400 invalid_token`, the same answer as a bad token.
- F8. Rate limits, added to `RateLimits` with the E2 rules (zero is default, `-1` off):

  | Field | Key | Default |
  |---|---|---|
  | `EmailLinkPerIP` | client IP, for `/password/forgot` and `/magic-link` together | 10 per hour |
  | `EmailLinkPerEmail` | email hash, both flows together | 3 per hour |
  | `TokenUsePerIP` | client IP, for `/password/reset` and `/magic-link/verify` | 14 per minute |

  The per-email limit caps how many emails one address can be sent. Tokens have 256 bits, so `TokenUsePerIP` limits load rather than guessing.
- F9. Audit events: `password.reset.requested` and `magic_link.requested` (user ID when the account exists), `password.reset.completed`, `token.revoke` with `reason: password_reset` for the revoke-all, and `login.success` with `method: magic_link` (password logins gain `method: password`). Failures on reset or verify are `password.reset.completed` / `login.failure` with outcome `failure` and `reason: invalid_token`.

## Seams under test (confirmed 2026-11-08)

| Seam | Catches | Misses |
|------|---------|--------|
| `storetest.TestOneTimeTokenStore` against memory, Postgres and Redis | Single use under concurrency, expiry, purpose isolation, `DeleteAllForUser` | — |
| `a.Handler()` via `httptest` with a recording `Mailer`, a fake clock and a recording `AuditSink`, both strategies | Same `202` for known and unknown emails, link shape, reset revokes sessions/tokens, magic link signs in, disabled accounts, expiry, single use, rate limits, events, endpoints absent when off | Real email delivery |
| `goauth.New` | Missing `Mailer`/store, bad `URL`, bad TTL | — |
| Go API `RequestPasswordReset` / `ResetPassword` / `RequestMagicLink` / `VerifyMagicLink` | Errors returned to the caller | HTTP wiring |
| Leak guard (E10), extended | Reset and magic-link tokens and new passwords never in events or logs | — |

## Tasks

- [x] T1 S2 S6: `OneTimeTokenStore` port, contract suite, memory store. Route: inline.
- [x] T2 S3 S7: `Mailer`, config, validation, background sender. Route: inline.
- [x] T3 S1 S2 S4 S8: password reset flow, limits, events. Route: inline.
- [x] T4 S5 S6 S8: magic link flow, limits, events. Route: inline.
- [x] T5 S2: Postgres and Redis `OneTimeTokenStore`, migration `0002`. Route: inline.
- [x] T6: README, example, leak guard extension. Route: inline.

## Log

- L1 (2026-11-08) User, on continuing with M6: "Si y me gustaría también que se pudiera la osoivkifad de passkey y magiclink todo según seleccione y active quien use el kit".
- L2 (2026-11-08) User approved splitting the work into M6 (reset + magic link), M7 (OAuth), M8 (passkeys, nested module with `go-webauthn/webauthn` v0.18.2): "Si". Recorded as D17; adapters move to M9 and the server to M10.
- L3 (2026-11-08) Route: all tasks inline; one dependent chain (port → config → flows → adapters), no writer trigger.
- L4 (2026-11-08) User approved F1–F9 and the seams: "su dake" (sic).
- L5 (2026-11-08) T1: RED (`undefined: goauth.OneTimeTokenStore`) → GREEN. `PurposePasswordReset` and `PurposeMagicLink` are exported constants. Mutations killed: token not deleted on consume, purpose ignored, no expiry check, `DeleteAllForUser` across purposes, duplicate create overwrites.
- L6 (2026-11-08) T2: RED (`undefined: goauth.Email`) → GREEN. `EmailLinkConfig{URL, TTL}` for both flows; `New` rejects a TTL without a URL, a URL that already has a `token` parameter, and any scheme other than https (http only for `localhost`, `127.0.0.1`, `::1`). `a.Flush(ctx)` waits for background sends, for graceful shutdown and for tests.
- L7 (2026-11-08) T3: RED (`RateLimits.EmailLinkPerIP undefined`) → GREEN.
  - New errors: `ErrInvalidToken` and `ErrNotEnabled`.
  - Audit refactor: `auditer(r)` captures the client details so background work can record events after the handler returns.
  - The `disablingStore` test helper now also marks accounts disabled when looked up by email.
  - Mutations killed: email sent to a disabled account, policy check removed, other reset tokens kept, sessions kept, refresh tokens kept, disabled account can reset, sends unbounded, wrong query parameter, http allowed, wrong default TTL, a `token` parameter allowed in the URL, missing `token.revoke` or `password.reset.requested` event, endpoints mounted when off. Sending synchronously deadlocks the blocking-mailer test, so it counts as killed; the run was stopped at the timeout, and the other mutations were rerun with `-timeout=90s`.
- L8 (2026-11-08) T4: RED (`RequestMagicLink undefined`) → GREEN.
  - `signIn(w, r, id, method)` now serves `/login` and `/magic-link/verify`; `login.success` carries `method` (`password` or `magic_link`), and `TestAudit_Flows` expects it.
  - `VerifyMagicLink` returns the identity without issuing a session or tokens, for apps with their own transport.
  - `TestMagicLink_Rejections` asks for more links than the default per-email limit, so it turns that limit off.
  - Mutations killed: wrong purpose on verify, `RequestMagicLink` with the reset TTL (after the Go API test began checking the email), wrong method, verify while off, endpoints mounted with reset, wrong requested event. Survived: the cookie sign-in dropping email and roles from the identity, which is equivalent, since the session stores only the user ID and both are reloaded on each request.
- L9 (2026-11-08) T5: RED (`undefined: postgres.NewOneTimeTokenStore`) → GREEN for both adapters.
  - Postgres: migration `0002_one_time_tokens`, with an index on `(user_id, purpose)`. `Consume` is a single `DELETE ... RETURNING`. The test helper now applies every migration in order, and the reverse for down.
  - Redis: `NewOneTimeTokenStore` (it panics on a Cluster client, like the other stores), a per-user, per-purpose index, and a consume script that leaves a wrong-purpose token in place.
  - Mutations killed: purpose ignored (both adapters), token not deleted, no expiry check (both), index shared across purposes, `DeleteAllForUser` across purposes.
- L10 (2026-11-08) T6: the leak guard now also runs a reset (weak password first, reuse after use), a magic link (used twice) and a failing mailer, and checks the reset and magic-link tokens, the new password and the rejected weak password. It passed; injected leaks fail it: reset token in an event, magic-link token in a log line, rejected password in a log line (this one only after the weak password was added to the secrets checked). README: new "Password reset and magic links" section, new limits and events, the one-time token stores, migration order and the cleanup statement for `goauth_one_time_tokens`. `Example_emailLinks` shows a `Mailer`, both flows and `Flush` on shutdown.
- L11 (2026-11-08) Checks: `go test -race ./...` green in all three modules (Postgres and Redis integration included); golangci-lint 0, gosec 0, govulncheck 0 in each.
- L12 (2026-11-08) User asked for `/code-review high` on M6 ("dale"). The first run reviewed M5 by mistake (wrong target); it was rerun on `0bc59fb..0395e45`. Ten findings, all confirmed in the code, all fixed. Each fix began with a failing test (RED, observed):
  - A password over the hasher's limit used up the token. It is now hashed before the token is consumed.
  - A reset could change the password and then fail to end sessions. Sessions now end before the password is stored, and again afterwards, which covers a login with the old password in between.
  - A reset left pending magic links valid. It now deletes them.
  - A concurrent rehash made the reset fail with 500. The compare-and-swap is now retried with the reloaded hash, up to 3 times.
  - Background sends had no deadline. Each send now gets 30 s.
  - A panic in the `Mailer` crashed the process. It is now recovered and logged.
  - `WaitGroup.Add` raced with `Flush`. The WaitGroup is replaced by a counter with an idle channel.
  - The Postgres doc comment was wrong about wrong-purpose tokens. Fixed.
  - `handleLogoutAll` now reuses `endAllForUser`.
  - The password error codes now come from one shared `passwordErrorCode`.
  - Mutations killed: magic or reset tokens kept, the first or second revoke removed, no retry, no recover, no timeout, idle channel not renewed, logout-all cookie clearing inverted. The last two survived at first and were killed after adding tests: a session opened during the reset, and the cookie cleared or not set on logout-all.
  - Also fixed: the M4 test `TestUserIndexDropsExpiredMembers` failed because the Docker Redis clock runs about 1 s off the host clock, more than the 200 ms its entries live. It now takes its times from Redis `TIME`.
  - Checks: `go test -race` green in all three modules; golangci-lint, gosec and govulncheck report 0 in each.
