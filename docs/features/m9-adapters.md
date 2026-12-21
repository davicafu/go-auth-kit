# M9 Adapters and docs

Objective: go-auth-kit works with chi, gin and echo with the least code that is safe, with runnable, tested examples for net/http, chi, gin and echo, and the docs ready for v1.0 (PRODUCT_SPEC.md G4, D2, D11, NFR-2, NFR-6, M9).
Branch: `feat/m9-adapters` (from `feat/m8-passkeys`). Test runner: `go test -race ./...` in each module. Delivery: local commits only, no push, no tag.

## Scope

In scope:

- Integration with chi, gin and echo: mounting `a.Handler()` and `a.JWKSHandler()`, and using `Authenticate`, `RequireRole`, `RequirePermission` (and the `All` variants), with the identity readable in the framework's handlers.
- A runnable, tested example per framework, plus net/http.
- Docs for v1.0: README (replace "Target API" and "Project layout (planned)"), godoc review of the public API, a CHANGELOG.

Non-goals:

- Tagging or publishing v1.0. Tags are outward-facing; they wait for the user.
- Adapters for other frameworks (fiber, fasthttp-based ones cannot run `net/http` middleware without a conversion layer).
- Changing the core API.

## Specs

- S1 (G4) "Works with `net/http` and ships adapters for chi, gin and echo."
- S2 (D2, D11) The core must not depend on any framework; framework code lives in nested modules.
- S3 (NFR-6) "Documentation: README, godoc, and runnable examples for net/http, chi, gin and echo."
- S4 (Testing) "HTTP-level tests per adapter."
- S5 (NFR-2) "Semantic versioning; stable public API from v1.0."

## Decisions (approved 2026-11-12)

Checked against the framework sources (chi v5.5.0, gin v1.12.0, echo v4.16.4 and v5.4.5):

- P1. **chi needs no adapter.** chi routers take `func(http.Handler) http.Handler` middleware and `http.Handler` mounts as they are, so `r.Use(a.Authenticate)` and `r.Mount("/auth", a.Handler())` already work. A wrapper module would add nothing (deletion test). chi gets a tested example module instead.
- P2. **echo needs no adapter either.** `echo.WrapMiddleware` (v4 and v5) runs a `net/http` middleware, passes the request with the identity on to the next handler, and stops the chain when the middleware answers (401/403). `echo.WrapHandler` mounts the handler. echo gets a tested example module, on v5 (the current major), with a note for v4 (same two calls).
- P3. **gin gets one small adapter module, `go-auth-kit/adapters/gin`.** gin only wraps handlers (`gin.WrapH`), not middleware. The adapter is one function, `Middleware(mw func(http.Handler) http.Handler) gin.HandlerFunc`, which works for `a.Authenticate`, `a.RequireRole(...)` and the others:
  - it runs `mw` with a next that sets `c.Request` to the request carrying the identity and calls `c.Next()`;
  - if `mw` answered instead (did not call next), it calls `c.Abort()`, so no later handler runs. This is the security property the tests pin.
  - Handlers read the identity with `goauth.FromContext(c.Request.Context())`.
- P4. **Examples live in `examples/`, one nested module each** (`examples/nethttp`, `examples/chi`, `examples/gin`, `examples/echo`), each with an `httptest` test: public route, 401 without credentials, 200 signed in with the identity, 403 for a missing role, and the auth endpoints mounted under `/auth`. They use memory stores and the cookie strategy, plus one JWT case. They are not published APIs, so they can change freely.
- P5. **Prefix mounting.** Each example mounts the handler under `/auth` with `http.StripPrefix` (or the framework's group), and the README states the rule: cookie paths and `OAuth.CallbackURL` must match where it is mounted.
- P6. **v1.0 readiness, without tagging:** a CHANGELOG with the v1.0.0 entry, README sections replaced with the real API, a godoc pass (every exported identifier documented, package docs for each module), and the list of module paths to tag together (`go-auth-kit`, `oauth`, `passkey`, `store/postgres`, `store/redis`, `adapters/gin`). Nested modules use `replace => ../`; the release steps drop it for the tagged version, so the README lists them for the user.

## Seams under test

| Seam | Catches | Misses |
|------|---------|--------|
| `adapters/gin` via `httptest` against a gin engine | Identity reaches gin handlers; 401 and 403 abort the chain (a later handler never runs); CSRF rejection under the cookie strategy aborts too | Other gin middleware orderings |
| Each example module via `httptest` | The documented wiring actually works per framework, both strategies where relevant | Production servers |
| Core suite | Unchanged | — |

## Tasks

- [x] T1 S1 S2 S4: `adapters/gin` module, with tests.
- [x] T2 S3 S4: example modules for net/http, chi, gin and echo, with tests.
- [x] T3 S3 S5: README (real API, layout, mounting rule), CHANGELOG, godoc pass, release checklist.

## Log

- L1 (2026-11-12) User, starting M9 after the M8 review fixes: "vale dale, ese deberia ser el mas facil?".
- L2 (2026-11-12) Route: inline; units are small. Checked chi (native `net/http` middleware), echo `WrapMiddleware` in v4.16.4 and v5.4.5 (sets the request, stops when the middleware answers), gin v1.12.0 (only `WrapF`/`WrapH`, no middleware wrapper).
- L3 (2026-11-12) User, approving the design: "si, me parece perfecto".
- L4 (2026-11-12) T1: `adapters/gin`, RED (no package), GREEN. Tests per strategy: identity reaches gin handlers; 401, 403 (role and permission) and the CSRF refusal abort the chain (recorded handlers prove no later one runs). Mutations killed: no `Abort`, inverted `Abort`, no `c.Request` update, and `c.Next()` outside `next` (pinned by an ordering test, since go-auth-kit's own middleware cannot tell). govulncheck found GO-2026-5676 reachable through gin v1.12.0's `quic-go` v0.59.0; the module requires `quic-go` v0.59.1 and `golang.org/x/net` v0.62.0 (GO-2026-6866, not reachable) so users get the fixed versions.
- L5 (2026-11-12) T2: examples for net/http (cookie and JWT, plus JWKS), chi v5.5.0, gin v1.12.0 (through `adapters/gin`) and echo v5.4.5, each a nested module with `routes(*goauth.Auth) http.Handler` and an `httptest` test: health, 401 anonymous, register and login through the mounted handler, identity at `/api/me`, 403 then 200 at `/api/admin` after `AssignRole`, and a cross-site POST to `/auth/logout` refused (CSRF). Removing the protection in each example fails its test (mutations killed). The gin example resolves `quic-go` v0.59.1 and `x/net` v0.62.0 through the adapter's requirements. gosec G101 on the test password is a fixture, marked `#nosec`.
- L6 (2026-11-12) T3: README "Target API" and "Project layout (planned)" replaced with the real framework table, the gin adapter, the mounting rule and the module layout; status set to release candidate. CHANGELOG with the unreleased v1.0.0 entry; checking it against the code found that refresh tokens are not rotated, so it says so. `docs/RELEASING.md` lists the six modules and tags, and the step that replaces each nested module's `replace` with `require github.com/davicafu/go-auth-kit v1.0.0` before tagging it. Godoc: an `go/ast` scan of every non-test package (checked first on a probe with a missing comment) found no undocumented exported identifier; every module has a package comment. PRODUCT_SPEC G4, D2 and M9 updated to the approved design. `go vet` clean in all ten modules. No tag created.
