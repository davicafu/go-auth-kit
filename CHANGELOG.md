# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/) from v1.0.0.

## [Unreleased]

The first release, planned as v1.0.0 of every module listed in [docs/RELEASING.md](./docs/RELEASING.md).

### Added

- Managed-mode registration and login with bcrypt (configurable cost, transparent rehash), NFKC-normalized passwords, and responses that do not reveal whether an account exists.
- Two strategies, chosen in `Config.Strategy`: cookie sessions (absolute and idle expiry, CSRF protection) and RS256 JWT access tokens with revocable refresh tokens (not rotated) and a JWKS endpoint.
- RBAC: role → permission map in code, role assignments in a `RoleStore`, `RequireRole`, `RequirePermission`, their `All` variants and `Can`.
- Rate limits on by default (in memory, or Redis), fixed windows per IP and per email.
- Audit events through a pluggable `AuditSink` (default: `log/slog`), with no secrets recorded.
- Opt-in password reset and magic links, with single-use, expiring tokens sent through a `Mailer`.
- `Config.Password.Disabled` turns passwords off; it needs OAuth or magic links. `Auth.CreateUser` creates an account from an email alone, from Go only.
- Opt-in OAuth sign-in, sign-up and explicit linking, with state and PKCE; GitHub and Google providers in the `oauth` module.
- Opt-in WebAuthn passkeys (discoverable credentials, user verification required, at most 5 per user) in the `passkey` module.
- Stores: in memory, Postgres (`store/postgres`, SQL migrations `0001`–`0004`) and Redis (`store/redis`), with shared contract tests in `storetest`.
- `adapters/gin`, and tested examples for net/http, chi, gin and echo.

### Security

- A password reset ends every session and refresh token, and removes the user's OAuth links and passkeys.
- A passkey can be registered only with credentials issued after the account's last change.
