# Verifying go-auth-kit

A checklist to start the project and check everything: first the automated checks, then what only a person can see in a browser. Tick the boxes as you go (`- [x]`).

## 0. Prerequisites (once)

- [ ] Go 1.26 or later: `go version` (1.27.4+ to have no known standard-library vulnerability).
- [ ] Colima running: `colima status` (start it with `colima start`). `docker context show` prints `colima`.
- [ ] Tools in `$(go env GOPATH)/bin`:
  ```bash
  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
  go install github.com/securego/gosec/v2/cmd/gosec@latest
  go install golang.org/x/vuln/cmd/govulncheck@latest
  ```

## 1. Start the test databases

- [ ] From the repository root:
  ```bash
  docker compose up -d --wait
  ```
  Expected: `postgres` and `redis` are `Healthy` (Postgres on `127.0.0.1:55433`, Redis on `127.0.0.1:56379`).

## 2. Automated checks: every module

- [ ] Run:
  ```bash
  scripts/check.sh
  ```
  Expected: the last line is `ALL CHECKS PASSED (11 modules)`. For each module it runs `gofmt`, `go vet`, `golangci-lint`, `gosec`, `govulncheck` and `go test -race`; the store tests run against the databases from step 1. A failure prints the module, the step and the end of its output. One module only: `scripts/check.sh store/postgres`.

What the tests cover, so you know what a pass means:

| Module | Covers |
|---|---|
| `.` (core) | Register, login, both strategies, CSRF, RBAC, rate limits, audit events, password reset, magic links, OAuth (fake provider), passkeys (fake ceremony), reset removing sessions, links and passkeys, no secrets in logs or events |
| `oauth` | GitHub and Google providers against fake HTTP servers |
| `passkey` | Real WebAuthn registration and sign-in through go-webauthn, with a software authenticator |
| `store/postgres`, `store/redis` | The store contracts against real Postgres and Redis, migrations up and down |
| `adapters/gin` | Identity reaching gin handlers; 401, 403 and CSRF stopping the chain |
| `examples/*` | Each example's documented wiring; the demo's flows |

## 3. An API example with curl

- [ ] Start the chi example: `cd examples/chi && go run .` (port 8080; if another program uses 8080, stop it first).
- [ ] In another terminal (use `127.0.0.1`, as in every command here):
  ```bash
  B=127.0.0.1:8080; J='Content-Type: application/json'
  curl -i $B/api/me                                                         # 401
  curl -X POST $B/auth/register -H "$J" -d '{"email":"ada@example.com","password":"correct horse battery"}'   # 201
  curl -c jar.txt -X POST $B/auth/login -H "$J" -d '{"email":"ada@example.com","password":"correct horse battery"}'   # 200
  curl -b jar.txt $B/api/me                                                 # 200, your user
  curl -i -b jar.txt $B/api/admin                                           # 403 (no admin role)
  curl -i -X POST $B/auth/login -H "$J" -d '{"email":"ada@example.com","password":"wrong password"}'   # 401
  curl -i -b jar.txt -X POST $B/auth/logout                                 # 204
  curl -i -b jar.txt $B/api/me                                              # 401
  ```
- [ ] The server's terminal shows one `goauth.audit` line per step (register, login.success, authz.denied, login.failure, logout), with no password or cookie value in them.

The same works with `examples/nethttp`, `examples/gin` and `examples/echo`.

## 4. The browser demo

- [ ] Start it: `cd examples/demo && go run .`, then open **http://localhost:8090** (exactly `localhost`: passkeys are bound to that name). Keep the "Audit events" and "HTTP calls" panels in view; each step below should appear there.

Account and roles:

- [ ] **Register**, then **Sign in**: the header shows your email and `roles: none`.
- [ ] **Call /api/admin**: 403. **Give me the admin role**, call again: 200, and the header shows `roles: admin`.
- [ ] **Sign in** with a wrong password: 401 `invalid_credentials`, and a `login.failure` event.

Passkeys (Chrome 129+, Safari 18+ or Firefox 119+):

- [ ] Signed in, **Add a passkey**: the browser asks for Touch ID, Windows Hello, a phone or a security key; the passkey appears in the list, and a `passkey.register success` event.
- [ ] **Sign out**, then **Sign in with a passkey**: you are in without typing anything; `login.success` with `method=passkey`.

Email links:

- [ ] **Email me a sign-in link**: an email appears in the Outbox. Sign out, open its link, **Sign in with this link**: you are in.
- [ ] Open the same link again and use it: refused (`invalid_token`, single use).
- [ ] **Forgot my password**, open the link in the Outbox, **Set the new password**: the banner says every session ended. Sign in with the new password works, the old one does not.
- [ ] **Sign in with a passkey** with the passkey from before: refused. A password reset removes every passkey.

GitHub (optional, needs your own OAuth App):

- [ ] Create a GitHub OAuth App with callback `http://localhost:8090/auth/oauth/github/callback`, then start the demo with `GITHUB_CLIENT_ID=... GITHUB_CLIENT_SECRET=... go run .`. **Sign in with GitHub** takes you to GitHub and back signed in. With an email that already has a password account, it is refused with `account_exists` (no linking by email).

## 5. Stop everything

- [ ] `Ctrl+C` the example and demo servers.
- [ ] `docker compose down` (the databases keep nothing: their data is in memory).
