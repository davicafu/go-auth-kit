# Passwordless: turn the password off, create accounts by email

Objective: an application can run without passwords, and can create an account from an email alone (PRODUCT_SPEC.md D20, FR-42, FR-43).
Requested 2026-12-23. Test runner: `scripts/check.sh`.

## Scope

- `Config.Password.Disabled`: no `/register`, `/login`, `/password/forgot` or `/password/reset`.
- `Auth.CreateUser(ctx, email)`: an account without a password, from Go only.

Non-goals: a public sign-up endpoint by email; an invitation flow (tokens, expiry, who may invite: the application's); a setting per user; erasing stored password hashes; sign-up with a passkey (D19).

## Decisions

- W1. The option is a negative (`Disabled`), so its zero value keeps today's behaviour for every existing `Config`.
- W2. With it on, `Register`, `Login`, `RequestPasswordReset` and `ResetPassword` return `ErrNotEnabled`, like every other flow that is off.
- W3. `New` returns `ErrInvalidConfig` unless OAuth or magic links are on. Passkeys do not count: only a signed-in user can add one, so nobody could get in the first time.
- W4. `Config.PasswordReset` is ignored, not refused, while the password is off: one switch turns everything off, and back on.
- W5. Stored hashes stay. They cannot be used while the password is off, and work again if it is turned back on.
- W6. `CreateUser` works with the password on or off. With it on, the user can set a password through a reset, like an account created by OAuth.
- W7. `CreateUser` returns `ErrEmailTaken` for an existing email. It reveals that the account exists, so it is not mounted as a route, and the caller must not pass that answer to an anonymous client.
- W8. `CreateUser` sends no email and records no audit event, like `Register` called from Go: there is no request to describe. The caller sends the link with `RequestMagicLink`.

- W9. An account from `CreateUser`, or one that only had a password, is refused by OAuth with `account_exists` until its user links the provider from inside the app: D18 stays as it is. With OAuth alone on, those users cannot get in, so the README says to turn on magic links first.

Trade-off: without password reset, nothing removes a user's passkeys, OAuth links and sessions in one step. `/logout-all` ends sessions and `DELETE /passkeys/{id}` removes a passkey.

## Acceptance

- [x] T1 Password off: the four routes answer 404, the four Go functions return `ErrNotEnabled`, and an account that already had a password cannot use it.
- [x] T2 Password off with neither OAuth nor magic links (nothing, or passkeys only): `New` fails with `ErrInvalidConfig`. With either one, it succeeds.
- [x] T3 `CreateUser`: normalizes the email, stores no hash, refuses an invalid or taken email; password login on that account fails.
- [x] T4 Password off, end to end under both strategies: `CreateUser` → `RequestMagicLink` → verify → `/me`.
- [x] T5 No existing test changes. Every module passes `scripts/check.sh`.

## Evidence

- 2026-12-23 RED: `c.Password.Disabled undefined`; then, with the API added without behaviour, all four tests failed on behaviour (`/register` answered 409, `New` accepted the three bad configs, no user was stored).
- GREEN: core suite passes with no existing test changed. `TestCreateUser_IsNotLinkedByEmail` was added afterwards to pin W9, which already held.
- Mutations, all killed: routes kept, reset kept, `Register` or `Login` not guarded, passkeys accepted as a first sign-in, magic links not accepted as one, email not normalized.
- `scripts/check.sh`: 66 of 66 steps pass over the 11 modules, with Postgres and Redis (Go 1.27.5).
