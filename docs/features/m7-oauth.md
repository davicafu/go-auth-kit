# M7 OAuth

Objective: opt-in sign-in with GitHub and Google through a provider interface, using the authorization code flow with `state` and PKCE (PRODUCT_SPEC.md §6.6, D17, M7).
Branch: `feat/m7-oauth` (from `feat/m6-email-tokens`). Test runner: `go test -race ./...` in each module, with Postgres from `compose.yaml`. Delivery: local commits only, no push.

## Scope

In scope:

- The `OAuthProvider` port, plus GitHub and Google adapters in a new nested module `go-auth-kit/oauth` (D11), built on `golang.org/x/oauth2` v0.37.0.
- The `OAuthIdentityStore` port, with memory and Postgres adapters (migration `0003`) and a `storetest` contract suite.
- Sign-in, sign-up and explicit linking through OAuth, for both strategies.
- A rate limit and audit events for OAuth.

Non-goals:

- Unlinking a provider and listing linked providers (later).
- Automatic linking by email (see G4).
- A Redis identity store. Identities are durable data, like users, and Redis holds only short-lived data.
- Providers beyond GitHub and Google. The interface allows adding them (FR-21).
- OpenID Connect `id_token` verification. Google's profile is read from its userinfo endpoint over TLS with the access token.
- External-identity mode (FR-14).

## Specs

- S1 (FR-20) "Authorization Code flow with `state` and PKCE."
- S2 (FR-21) "Provider interface so new providers can be added without changing the core."
- S3 (FR-22) "Identities are stored as `(provider, provider_user_id)` linked to a user."
- S4 (FR-23) "Account linking by email is only allowed when the provider asserts the email is verified."
- S5 (FR-24) "On success, the module issues a session or tokens according to the configured strategy."
- S6 (FR-30, FR-35, FR-37) The OAuth callback is rate limited. Events include `oauth.login` and `oauth.link`. OAuth codes are never logged.
- S7 (D17) User, 2026-11-08: "me gustaría también que se pudiera la osoivkifad de passkey y magiclink todo según seleccione y active quien use el kit" (sic). A method that is not configured has no endpoints.

## Decisions (approved 2026-11-08)

### Provider interface

- G1. `OAuthProvider` port:
  - `Name() string`: the URL segment, `[a-z0-9-]+`, for example `github`.
  - `AuthCodeURL(state, codeChallenge, redirectURI string) string`.
  - `Exchange(ctx, code, codeVerifier, redirectURI string) (OAuthProfile, error)`.
  - `OAuthProfile` holds `Subject`, `Email` and `EmailVerified`.
  - Adapters: `oauth.GitHub(clientID, clientSecret)` with scope `user:email`, which reads `/user` and `/user/emails`, taking the primary verified email. `oauth.Google(clientID, clientSecret)` with scopes `openid email`, which reads the userinfo endpoint (`sub`, `email`, `email_verified`).
  - Both send S256 PKCE. The code challenge is computed by the core, so a new provider cannot forget it.
  - Endpoints can be overridden only in tests, with real ones by default.
  - Verified in T3: GitHub has supported PKCE (S256) on OAuth apps since 2025-07-14 (https://github.blog/changelog/2025-07-14-pkce-support-for-oauth-and-github-app-authentication/).

### Configuration

- G2. `Config.OAuth`:
  - `CallbackURL`: the public base of go-auth-kit's routes, for example `https://api.example.com/auth`. Each provider's callback is `<CallbackURL>/oauth/<name>/callback`, which must be registered with the provider.
  - `RedirectURL`: the app page the browser lands on afterwards.
  - `Providers []OAuthProvider`.
  - Both URLs must be https, with http allowed only for localhost (same rule as M6). OAuth requires `Config.OneTimeTokens` and `Config.OAuthIdentities`.
  - With no providers, OAuth has no endpoints.

### Flow and state

- G3. Flow and state:
  - **Login start.** `GET /oauth/{provider}/login` creates a random `state`, stored hashed as a one-time token with purpose `oauth_state:<provider>`, for 10 minutes. It creates a PKCE verifier and sets it in an HttpOnly, SameSite=Lax cookie `goauth_oauth`, scoped to the path of `CallbackURL` plus `/oauth/`, for 10 minutes. The cookie is Secure unless `CallbackURL` is http on localhost. It then redirects (302) to the provider.
  - **Callback.** `GET /oauth/{provider}/callback` consumes the `state`. It is single-use, and an unknown, expired or wrong-provider `state` is rejected. It then exchanges the `code` using the cookie's verifier and clears the cookie.
  - **Browser binding.** A callback opened in another browser has no cookie, or the wrong one, so the provider rejects the PKCE verifier. Neither the `state` nor the `code` is ever logged.
  - **Linking.** `POST /oauth/{provider}/link`, while signed in with either strategy, stores a link ticket, a one-time token with purpose `oauth_link:<provider>` holding the user's ID, valid for 5 minutes. It returns `{"url": "<CallbackURL>/oauth/<provider>/login?link=<ticket>"}`. The app navigates there, and the login start consumes the ticket and stores the `state` with that user's ID.
  - **Why a navigation.** The cookie is then set during a first-party navigation even when the app runs on another site, which third-party cookie blocking would otherwise prevent.
  - **Concurrent flows.** Two flows started at once in one browser share the cookie, so the first one fails with `invalid_state` and can simply be retried.
- G4. Account matching on callback. Recommendation: no automatic linking by email.
  - A known `(provider, subject)` signs in its user. A disabled account fails with `account_disabled`.
  - An unknown identity whose verified email belongs to no account creates the account with no password, plus the identity: this is sign-up (S4).
  - An unknown identity whose email already has an account fails with `account_exists`. The user signs in some other way and links the provider explicitly (G3).
  - Reason: go-auth-kit does not verify emails at password registration. If go-auth-kit linked automatically by verified email, an attacker could register the victim's email with a password first, then still log in with that password after the victim's first Google login: account pre-hijacking.
  - An unverified or missing email fails with `email_unverified`.
  - Linking an identity that already belongs to another user fails with `identity_taken`.
- G5. Delivering the result. The callback is a browser navigation, so it always ends with a 302 to `RedirectURL`:
  - **Cookie strategy:** sets the session cookie, then redirects.
  - **JWT strategy:** redirects to `RedirectURL#code=<code>`, a one-time token with purpose `oauth_exchange`, valid for 60 seconds. The app reads it from the fragment, which is never sent to servers, and then calls `POST /oauth/{provider}/exchange {code}` to get the token pair. The fragment also carries `provider`. The exchange purpose is `oauth_exchange:<provider>`, so the success event can name the provider.
  - **Linking:** redirects to `RedirectURL#link_code=<code>&provider=<name>`. The app completes the link with `POST /oauth/{provider}/link/complete {code}`, signed in as the user who started it (review fix #2).
  - **Errors:** redirect to `RedirectURL?error=<code>`. Codes: `access_denied`, `invalid_state`, `account_exists`, `email_unverified`, `identity_taken`, `account_disabled`, `provider_error` and `server_error` (a store failure, logged).
- G6. Accounts with no password. Accounts created through OAuth store an empty password hash.
  - Password login fails for them like a wrong password, including the timing, and without the "unusable password hash" warning.
  - They can set a password through password reset (M6) when it is enabled.

### Stores, limits and events

- G7. `OAuthIdentityStore`:
  - `Create(ctx, OAuthIdentity) error` returns `ErrIdentityTaken` for a duplicate `(provider, subject)`.
  - `Get(ctx, provider, subject) (OAuthIdentity, error)` returns `ErrIdentityNotFound` when there is none.
  - `OAuthIdentity` holds `Provider`, `Subject`, `UserID` and `CreatedAt`.
  - Postgres: migration `0003`, table `goauth_oauth_identities`, primary key `(provider, subject)`, with an index on `user_id`.
  - Sign-up creates the user, then the identity. If the identity insert fails, the user is left with no way in. This is reported as `server_error` and logged; a retry signs in through the email match, which then fails with `account_exists`. Accepted, as there is no cross-store transaction.
- G8. Rate limit: `RateLimits.OAuthPerIP` defaults to 14 per minute. It covers `/login`, `/link`, `/callback` and `/exchange` together. The exchange route exists only under the JWT strategy.
- G9. Events. The existing events carry the method, as with magic links:
  - Sign-in: `login.success` / `login.failure` with `method: oauth` and `provider`.
  - Sign-up: `register` with `method: oauth`.
  - Linking: `oauth.link`, with outcome `success` or `failure`.
  - FR-35's `oauth.login` is not emitted separately, because it would duplicate `login.success`.

## Seams under test

| Seam | Catches | Misses |
|------|---------|--------|
| `storetest.TestOAuthIdentityStore` against memory and Postgres | Duplicate identity, lookup, isolation between providers | — |
| `a.Handler()` via `httptest`, with a fake `OAuthProvider` and both strategies | State single use, expiry and wrong provider, missing verifier cookie, PKCE challenge sent, each G4 outcome, the cookie and JWT results, the exchange code used once and expiring, linking, the rate limit, events, endpoints absent when off | Real provider behaviour |
| `oauth.GitHub` / `oauth.Google` against `httptest` servers that mimic their endpoints | Request shape (PKCE and scopes), choosing the primary verified email, `email_verified`, error statuses | Real provider changes |
| `goauth.New` | Bad URLs, duplicate or invalid provider names, missing stores | — |
| Leak guard (E10), extended | `state`, `code`, verifier and exchange code never appear in events or logs | — |

## Tasks

- [x] T1 S3: `OAuthIdentityStore` port, contract suite, memory store.
- [x] T2 S1 S2 S4 S5 S6 S7: core flow (config, start, callback, linking, exchange), G6, limit, events. Tested against a fake provider.
- [x] T3 S2: `oauth.GitHub` and `oauth.Google` adapters (dependency `golang.org/x/oauth2`).
- [x] T4 S3: Postgres `OAuthIdentityStore`, migration `0003`.
- [x] T5: README, example, leak guard extension, PRODUCT_SPEC updates (open question on linking, FR-35 note).

## Log

- L1 (2026-11-08) User, after M6 and the review fixes, on starting M7: "dale".
- L2 (2026-11-08) Route: all tasks inline. One dependent chain (port, flow, adapters, store), no writer trigger. `golang.org/x/oauth2` latest is v0.37.0 (2026-08-25, go 1.26.0).
- L3 (2026-11-08) User approved G1–G9 and the seams, including no automatic linking by email: "si, se garantiza la seguridad siempre en un modulo como este".
- L4 (2026-11-08) T1: RED (`undefined: goauth.OAuthIdentityStore`) → GREEN. New errors `ErrIdentityNotFound` and `ErrIdentityTaken`. Mutations killed (memory): a duplicate overwrites, provider ignored on create, provider ignored on get.
- L5 (2026-11-08) Refined during T2, within the approved design:
  - Linking starts with a navigation to go-auth-kit (a link ticket), so the PKCE cookie is always first-party.
  - The exchange route carries the provider.
  - Error code `server_error` added for store failures during the callback.
- L6 (2026-11-08) T2: RED (`undefined: goauth.OAuthProfile`) → GREEN, 42 OAuth tests run against a fake provider that checks PKCE.
  - Refactors: `signIn`, `loginJWT` and the new `startSession` take extra event metadata. The cookie session no longer writes its response itself, so the OAuth callback can redirect instead. `parseHTTPSURL` is shared with the M6 email links.
  - G6: an empty password hash fails login without the "unusable hash" warning.
  - Sign-up relies on `UserStore.Create` returning `ErrEmailTaken` instead of looking the email up first. This is simpler and safe under concurrency (an equivalent mutation showed the lookup was redundant).
  - Mutations killed: the challenge encoding, a purpose shared by every provider, the error parameter ignored, a missing cookie not checked, an empty subject accepted, an unverified email accepted, a taken identity ignored, a disabled user signing in (callback and exchange), the state and exchange TTLs, the cookie not cleared, not Secure or not HttpOnly, the link user dropped, the empty-hash warning, an email that is taken signing in, and the three config checks.
- L7 (2026-11-08) T3: RED (`undefined: provider`) → GREEN. Package `go-auth-kit/oauth` with `GitHub` and `Google`.
  - Endpoints are written out literally, because `golang.org/x/oauth2/google` would pull in `cloud.google.com/go/compute/metadata`.
  - HTTP client timeout is 10 s. API responses are read up to 1 MiB.
  - GitHub uses the primary email, with its `verified` flag.
  - Tests use `httptest` servers that check the code, verifier, redirect URI and client credentials.
  - Mutations killed: the `plain` method, no verifier, no redirect URI on exchange, the first verified email instead of the primary one, the HTTP status ignored, an empty subject, a zero GitHub ID, `email_verified` forced on, the wrong GitHub scope.
- L8 (2026-11-08) T4: RED (`undefined: postgres.NewOAuthIdentityStore`) → GREEN against Postgres. Migration `0003_oauth_identities`: primary key `(provider, subject)`, index on `user_id`. `Create` uses `ON CONFLICT DO NOTHING` plus a row count, the same pattern as `0002`. Mutations killed: provider ignored on get, a key without the provider, a duplicate surfacing as a raw error, a down migration that keeps the table.
- L9 (2026-11-08) T5:
  - Leak guard: `TestNoOAuthSecretsInAuditEventsOrLogs` covers both strategies: sign-up, exchange (also replayed), link (also with the ticket reused), `account_exists` and a provider error. It checks the code, state, verifier, exchange code, link ticket and the session or tokens. It needed `OAuthPerIP` off, since it runs more than 14 flows. Injected leaks caught: the code in a log, the state in an event, the link ticket in a log.
  - README: new "OAuth sign-in" section, plus the storage matrix, cleanup note, limit, events and security notes. Framework adapters are relabelled M9.
  - `Example_oauth` added.
  - PRODUCT_SPEC: D18 (no linking by email, exchange code); the account-linking open question is removed; FR-35 notes `login.success` with `method: oauth`.
- L10 (2026-11-08) Checks: `go test -race` green in all three modules (Postgres and Redis integration included); golangci-lint, gosec and govulncheck report 0 in each.
- L11 (2026-11-08) User asked for `/code-review high` on M7 ("dale"). It reviewed `feat/m6-email-tokens..feat/m7-oauth`. Nine findings: eight fixed, and the ninth (a JSON 404 for an unknown provider) kept. Each fix began with a failing test (RED, observed).
  - #1 Pre-hijacking through linking. Whoever registers someone else's email could link their own provider account, and a password reset kept that link. `OAuthIdentityStore.DeleteAllForUser` is new (memory, Postgres, contract suite), and a reset now removes every linked identity.
  - #2 Link CSRF. A link URL opened in another person's browser linked that person's provider account to the sender. In link mode the callback no longer stores the link. It lands with `#link_code=` (60 s), and only the user who started the link can complete it with `POST /oauth/{provider}/link/complete`; anyone else gets `403 link_mismatch`.
    - The code is `base64url(subject).<random>`, and its purpose includes the subject, so no store schema changes.
  - #3 An identity store failure after `ErrIdentityTaken` was reported as `identity_taken`. It is now a logged server error.
  - #4 A rate-limited login start or callback answered with a JSON 429. It now lands on `RedirectURL?error=rate_limited` (and the callback clears the cookie). API routes still answer 429. `allow` is split into `checkLimit` and the 429 writer.
  - #5 `golang.org/x/oauth2` in the core module went against D11. `go-auth-kit/oauth` is now a nested module with a `replace`, the core `go.mod` no longer needs `oauth2`, and the example moved into that module.
  - #6 G7 said `provider_error` where the code uses `server_error`. The doc is fixed.
  - #7 A verified but unusable email is now logged at Warn.
  - #8 The GitHub headers are now set per provider instead of with `if name == "github"`.
  - #9 The subject check now lives in the core only.
  - Kept: an unknown provider on a GET still answers 404, since no flow exists for it.
  - Mutations killed: link mismatch ignored, Get error ignored, an identity taken by another user accepted, relinking the same user rejected, reset keeping links, link code TTL, a code without a dot, subject not bound, cookie kept when limited, a navigation answering 429, unusable email not logged, `DeleteAllForUser` across users (memory and Postgres), headers dropped.
