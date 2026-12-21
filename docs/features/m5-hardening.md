# M5 Hardening

Objective: rate limiting (memory + Redis), trusted client IP resolution, audit events through an `AuditSink` with a `slog` default, and a security test pass (PRODUCT_SPEC.md §6.5b, §6.8, §12, M5).
Branch: `feat/m5-hardening` (from `feat/m4-persistence`). Test runner: `go test -race ./...` in each module, with Redis from `compose.yaml`. Delivery: local commits only, no push.

## Scope

In scope:

- `RateLimiter` port, memory implementation in the core (the default), Redis implementation in `store/redis`, and a `storetest.TestRateLimiter` contract suite.
- Limits on login, register and refresh, keyed by client IP and, for login, by email.
- Client IP resolution with `Config.TrustedProxies`, used by rate limits, audit events and session/token metadata.
- `AuditSink` port, `NewSlogAuditSink`, and events for the M2–M3 flows.
- A security test pass against §12, filling only the gaps.

Non-goals (later milestones):

- Limits and events for password reset and OAuth (M6), which adds its own `RateLimits` fields.
- Metrics or tracing hooks (NFR-5, post-v1).
- Account lockout. Rate limits slow guessing; they do not disable accounts.

## Specs

- S1 (FR-29) "A `RateLimiter` interface with in-memory and Redis implementations."
- S2 (FR-30) "Applied to: login, register, refresh, forgot/reset password and OAuth callback."
- S3 (FR-31) "Keyed by client IP and, where applicable, by identifier (email/username). Limits and windows are configurable per endpoint."
- S4 (FR-32) "Exceeded limits return `429` with `Retry-After` and generate an audit event."
- S5 (FR-33) "Client IP resolution must be explicit and configurable (trusted proxies, `X-Forwarded-For` handling) to avoid spoofing."
- S6 (FR-34) "`AuditSink` interface; default implementation writes structured logs through `log/slog` to stdout."
- S7 (FR-35) Event types: `register`, `login.success`, `login.failure`, `logout`, `token.refresh`, `token.revoke`, `authz.denied`, `ratelimit.exceeded` (the reset and OAuth events come in M6).
- S8 (FR-36) "Each event includes timestamp, event type, outcome, user ID (if known), client IP, user agent, request ID and non-sensitive metadata."
- S9 (FR-37) "Passwords, tokens, session IDs, reset tokens and OAuth codes are **never** logged."
- S10 (FR-15/FR-19) Both strategies emit the same events and apply the same limits; RBAC denials generate an audit event.
- S11 (§12) "Security tests: JWT tampering, algorithm confusion, expired/revoked tokens, CSRF, enumeration timing, rate-limit enforcement [...]."

Decisions (approved 2026-11-08, with E3 lowered 30%):

- E1. Port: `RateLimiter{Allow(ctx, key string, limit Limit) (Decision, error)}` with `Limit{Requests int, Window time.Duration}` and `Decision{Allowed bool, RetryAfter time.Duration}`. Fixed-window counter: each call counts, and the window starts at the first request for a key. Trade-off: a client can send up to 2× the limit across a window boundary, in exchange for one `INCR` + `PEXPIRE` in Redis, an exact `Retry-After` and deterministic tests. For login brute force, which runs over hours, that burst is irrelevant.
- E2. `Config.RateLimiter` nil means the in-memory limiter, so limits are on by default. In-memory limits are per process, so the docs say to use Redis with several instances. `Config.RateLimits` sets each endpoint; a zero `Limit` uses the default, and `Requests: -1` turns that limit off.
- E3. Default limits (the spec's open question), 30% below the first proposal, rounded down (register 3.5 → 3):

  | Endpoint | Key | Default |
  |---|---|---|
  | login | IP | 14 / minute |
  | login | email | 7 / 15 minutes |
  | register | IP | 3 / hour |
  | refresh | IP | 42 / minute |

  Every attempt counts, successful ones included. The per-email limit lets an attacker who knows an email block that account's logins for 15 minutes. That cost is accepted and documented, because without it a distributed attack is unlimited per account.
- E4. A limiter error (Redis down) fails open: the request goes through and the error is logged at Error. Brute force is still slowed by bcrypt, and a cache outage does not become a login outage. Trade-off: no limits while it lasts.
- E5. Exceeded: `429 {"error":"rate_limited"}`, `Retry-After` in whole seconds rounded up, and a `ratelimit.exceeded` event with the endpoint and the key kind (`ip` or `email`), never the email itself. The limit is checked before the password is verified, so a blocked request costs no bcrypt.
- E6. Client IP: `Config.TrustedProxies []string` in CIDR form, validated by `New`. With none set, the IP is the TCP peer and `X-Forwarded-For` is ignored. When the peer is trusted, `X-Forwarded-For` is read right to left, skipping trusted addresses, and the first untrusted one is the client. Every `X-Forwarded-For` header line is used, and a malformed entry stops the walk at the last trusted hop. `Forwarded` (RFC 7239) is not read.
- E7. Audit port: `AuditSink{Record(ctx, AuditEvent)}`, with no error: an audit failure never fails an auth request, and each sink reports its own failures. `AuditEvent{Time, Type, Outcome, UserID, IP, UserAgent, RequestID string, Metadata map[string]string}`; `Outcome` is `success`, `failure` or `denied`. `Config.Audit` nil means `NewSlogAuditSink(Config.Logger)`, writing at Info with the message `goauth.audit`.
- E8. Request ID: `Config.RequestID func(*http.Request) string`. Nil reads `X-Request-ID`, keeping up to 128 printable ASCII bytes, since it comes from the client.
- E9. Events in M5:

  | Event | When | Outcome / metadata |
  |---|---|---|
  | `register` | `/register` | success; failure with `reason` (`email_taken`, `invalid_email`, `weak_password`) |
  | `login.success` | login | user ID, `strategy` |
  | `login.failure` | login | user ID only when the account exists; the submitted email is never recorded |
  | `logout` | `/logout`, `/logout-all` | `scope` `current` or `all` |
  | `token.refresh` | `/refresh` | success, or failure with `reason` (`invalid`, `revoked`, `expired`, `disabled`) |
  | `authz.denied` | `Require*` | `required_roles` or `required_permissions`; replaces the M3 Warn log |
  | `ratelimit.exceeded` | 429 | `endpoint`, `key` |

  `token.revoke` is reserved for revocation outside logout (password reset, M6).
- E10. Leak guard: one test drives every flow through a recording sink and a captured `slog` handler, then fails if any password, raw session ID, raw refresh token or access token appears in an event or log line.

## Seams under test (confirmed 2026-11-08)

| Seam | Catches | Misses |
|------|---------|--------|
| `storetest.TestRateLimiter` against the memory and Redis limiters | Counting, window reset, `RetryAfter`, key isolation | Distributed clock skew |
| `a.Handler()` via `httptest` with a fake clock and a recording `AuditSink`, both strategies | 429 + `Retry-After`, per-IP and per-email keys, limits off with `-1`, fail-open, each event and its fields | Real proxy topologies |
| Client IP resolution through `Handler` with crafted `RemoteAddr` / `X-Forwarded-For` | Spoofed headers from untrusted peers, multi-hop chains, malformed entries | `Forwarded` header (not read) |
| `goauth.New` | Invalid `TrustedProxies` CIDR, invalid limits | — |
| `NewSlogAuditSink` with a captured handler | Field names and level | Other sinks |
| Leak guard (E10) | Secrets in any event or log line | Secrets in a sink written by the user |

## Tasks

- [x] T1 S1: `RateLimiter` port, contract suite, memory limiter. Route: inline.
- [x] T2 S5: client IP resolution, `TrustedProxies`; session/token metadata use it. Route: inline.
- [x] T3 S2 S3 S4: limits on login, register and refresh, `429`, fail-open. Route: inline.
- [x] T4 S6 S7 S8 S10: `AuditSink`, slog sink, request ID, events. Route: inline.
- [x] T5 S9 S11: leak guard and security test gap pass. Route: inline.
- [x] T6 S1: Redis rate limiter in `store/redis`. Route: inline.
- [x] T7: README (rate limits, proxies, audit), PRODUCT_SPEC open question on defaults. Route: inline.

## Log

- L1 (2026-11-08) User: "Dale", to continuing with M5.
- L2 (2026-11-08) Route: all tasks inline. T6 is independent of T2–T5 but small (~150 lines), below the writer trigger.
- L3 (2026-11-08) User approved E1–E10 and the seams: "Me parece perfecto pero baja los límites un 30%". E3: login 14/min per IP and 7/15 min per email, register 3/hour, refresh 42/min.
- L4 (2026-11-08) T1: RED (`undefined: goauth.RateLimiter`) → GREEN. `goauth.NewMemoryRateLimiter` lives in the core because it is the default and `store/memory` imports the core. Mutations killed: no sweep of expired windows, off-by-one on the limit, window never resets, count not stored, no lock (with `-race`).
- L5 (2026-11-08) T2: RED (`TrustedProxies undefined`) → GREEN. `TrustedProxies` also accepts bare addresses; IPv4-mapped IPv6 peers are recorded as IPv4. Session and refresh-token metadata now use the resolved IP. Mutations killed: any peer trusted, trusted hops not skipped, malformed entries skipped, left-to-right walk, peer not unmapped and a bare address trusting everything (the last two after adding a case each).
- L6 (2026-11-08) T3: RED (`undefined: goauth.RateLimits`) → GREEN. `RateLimits{LoginPerIP, LoginPerEmail, RegisterPerIP, RefreshPerIP}` with exported defaults. The email key is the SHA-256 of the normalized email, so a shared limiter stores no addresses; malformed emails are limited by IP only, since they cannot log in. The default memory limiter uses `Config.Now`. `TestHandler_RegisterValidation` registers more than 3 accounts, so it turns the register limit off. Mutations killed: each limit removed, email key in clear or not normalized, fail-closed, `Retry-After` truncated, `-1` ignored, no defaults, a default changed, default limiter on the real clock, window not validated. The `ratelimit.exceeded` event comes with T4.
- L7 (2026-11-08) T4: RED (`undefined: goauth.AuditEvent`) → GREEN.
  - `Login` now wraps an internal `login` that also returns the account a credential failure was about, so `login.failure` names it without changing the public API.
  - `logout` reads the session or token first, best effort, to know its user; it is emitted only when a credential was sent. A refresh for a deleted user fails with reason `invalid`.
  - `TestDenialIsLogged` now expects the `authz.denied` event through the default slog sink instead of the M3 Warn line (E9).
  - Event and outcome names are exported constants.
  - Mutations killed: known user dropped from `login.failure` (normal and unusable-hash paths, the second after adding a test), JWT `login.success` missing, refresh success missing, wrong refresh reason, no `ratelimit.exceeded`, request ID not sanitized or not capped, slog record at wall-clock time, default sink ignoring `Config.Logger`, custom `RequestID` ignored, wrong `authz.denied` metadata.
- L8 (2026-11-08) T5: `TestNoSecretsInAuditEventsOrLogs` runs every flow for both strategies, including a failing and a denying limiter, with logs at Debug. It passed on the first run, as a guard over code that leaks nothing should; injected leaks fail it (password in `login.failure`, refresh token in a log line, session ID in `logout`). Gap pass against §12: JWT tampering, `alg: none`, HS256 keyed with the public key, unknown or missing `kid`, wrong `iss`/`aud`, missing `exp`/`sub`, future `nbf`, expired and revoked tokens, CSRF on `Handler` and `Authenticate`, and the dummy-hash comparison for unknown emails were already covered (M1–M2); rate-limit enforcement is new in T3. No other gaps found.
- L9 (2026-11-08) T6: RED (`undefined: redis.NewRateLimiter`) → GREEN. `redis.NewRateLimiter` passes `storetest.TestRateLimiter`; its counters expire with their window. It uses one key per call, so it accepts a Cluster client; the Cluster panic moved from the shared option parsing into the two store constructors. Mutation "no `PEXPIRE` on the first request" survived because the TTL check already covers it; the two branches were merged into one. Mutations killed: window extended on every request, no expiry, off-by-one, `RetryAfter` in the wrong unit, one key shared by every caller, cluster check removed from the session store.
- L10 (2026-11-08) T7: README documents rate limits (defaults, `TrustedProxies`, fail-open, per-email trade-off), the audit events and their fields, and which Redis components support Cluster; the M5 "Target API" snippet is gone because the API exists, and the planned `ratelimit/` and `audit/` directories are dropped from the layout (both live in package `goauth`). PRODUCT_SPEC.md records D16 and drops the open question on default limits. No new `Example`: the README snippet covers the configuration and adds no runnable behaviour.
- L11 (2026-11-08) Checks: `go test -race ./...` green in all three modules (Postgres and Redis integration tests included); golangci-lint 0, gosec 0, govulncheck 0 in each.
- L12 (2026-11-08) `/code-review high feat/m4-persistence..HEAD`: 10 findings, verified against the code.
  - Fixed, each with a RED test observed first unless noted:
    - #1: IPv6 clients got one limit per address, so rotating inside a /64 bypassed every per-IP limit. Rate-limit keys now group IPv6 by /64; audit events and metadata keep the full address.
    - #2: `X-Forwarded-For` entries with a port (`203.0.113.5:51234`, `[2001:db8::1]:443`) stopped the walk at the proxy, so every client shared its IP. They are now parsed.
    - #3: with limits on by default and `TrustedProxies` empty, a service behind a load balancer shares one limit for all users. go-auth-kit now logs a Warn the first time it ignores an `X-Forwarded-For` header, and the README says to set `TrustedProxies` behind a proxy.
    - #5: JWT `login.success` and `token.refresh` success were recorded before the token was signed, so a signing failure (500) was audited as a success. They are now recorded after the response is written. No RED: signing with a valid RSA key cannot be made to fail through the public API; covered by the existing event tests.
    - #6: a logout with an unknown cookie or refresh token was recorded as `logout` success. It is now recorded only when a session or token was found.
    - #7: `NewSlogAuditSink(nil)` panicked on the first event; nil now means `slog.Default()`.
    - #8: a window under 1 ms was accepted and became 0 ms in Redis, which turned the limit off. `New` now requires at least 1 ms.
    - #10: an IPv4-mapped IPv6 prefix in `TrustedProxies` never matched; it is now stored as its IPv4 prefix.
  - Documentation only: #4, the per-email lockout can be renewed every 15 minutes and successful logins count. E3 stays as approved; the README now says so and how to raise or turn off the limit.
  - Not changed: #9, the memory limiter's sweep runs under its lock once a minute. The memory limiter is for a single instance, and with IPv6 grouped by /64 an attacker needs a /64 per key. The wall clock, rather than a monotonic one, only matters on clock steps.
  - Mutations killed: port not parsed, mapped prefix not converted, warning on every request, no warning, IPv6 not grouped, logout of nothing recorded (both strategies), nil logger, sub-millisecond window accepted.
- L15 (2026-11-08) A second review pass, which by mistake reviewed this milestone during the M6 review, raised three new findings. All were confirmed in the code. The user approved the proposals: "si dale".
  - Trusted ranges. Every address inside a `TrustedProxies` range can set its own client IP. This is the standard semantics, so it is now documented on `Config.TrustedProxies` and in the README, whose example now uses a narrow range.
  - Memory limiter size. The memory limiter had no cap on the number of keys it stores, and clients choose the keys. It now holds at most 100,000. When full, a new key is allowed without being counted and returns `errRateLimiterFull`; keys already held are still counted, and `Auth` warns once instead of logging an error on every request. RED (`m.maxKeys undefined`) → GREEN. Mutations killed: no cap, full denies, held keys uncounted, warning on every request, full logged as an error, cap default zero.
  - Email key hash. The comment claimed the unkeyed SHA-256 email key was anonymous, but it can be reversed with a dictionary. The comment and README now say so. A keyed hash is deferred until there is a need.
  - Checks: `go test -race` green, golangci-lint, gosec and govulncheck report 0.
