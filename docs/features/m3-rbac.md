# M3 RBAC

Objective: roles and permissions, `RequireRole` / `RequirePermission` middleware and the `a.Can` API (PRODUCT_SPEC.md §6.5, M3).
Branch: `feat/m3-rbac` (from `feat/m2-strategies`). Test runner: `go test -race ./...`. Delivery: local commits only, no push.

## Scope

In scope:

- Hybrid model (decided 2026-11-07): the role → permissions map lives in code (`Config.RolePermissions`), so changing a role's permissions goes through a reviewed PR; user → role assignments live in a store (`RoleStore` port).
- `RoleStore` port, memory adapter and `storetest.TestRoleStore` contract suite.
- `a.AssignRole` / `a.UnassignRole`, which reject roles not declared in config.
- `Identity.Roles`, loaded per request (cookie) or carried in the `roles` claim (JWT).
- Middleware `RequireRole`, `RequirePermission` (any of) and `RequireAllRoles`, `RequireAllPermissions`.
- `a.Can(ctx, permission)`.
- `/me` returns roles and permissions.

Non-goals (later milestones):

- `AuditSink` (M5): until then a denial is logged through `Config.Logger`.
- Postgres `RoleStore` and the `roles` / `permissions` / `role_permissions` tables (M4).
- Admin HTTP endpoints to assign roles: assignment is a Go API only.
- Default role on registration, role hierarchies or wildcards.

## Specs

- S1 (FR-16) "Users have one or more roles; roles map to permissions."
- S2 (FR-17) "Middleware: `RequireRole(roles...)`, `RequirePermission(perms...)`, with "any of" semantics by default and an "all of" option."
- S3 (FR-18) "A programmatic API: `a.Can(ctx, "reports:read")`."
- S4 (FR-19) "Denials return `403` and generate an audit event."
- S5 (FR-8) "Access token: JWT [...] carries subject, roles and issuer/audience claims [...]."
- S6 (FR-15) "In both modes the module emits the same events and applies the same rate limits and RBAC checks."
- S7 (§9) "`GET /me` — Current identity, roles and permissions."

Decisions (approved 2026-11-07: "si por ahora me vale"):

- B1. `Config.Roles RoleStore` and `Config.RolePermissions map[string][]string`. Both optional together: with no `RolePermissions`, RBAC is off, no role can be assigned and `Require*` panics (B6). With `RolePermissions` set, `Roles` is required. Empty role or permission names fail `New` with `ErrInvalidConfig`.
- B2. `RoleStore{Roles(ctx, userID) ([]string, error); Assign(ctx, userID, role) error; Unassign(ctx, userID, role) error}`. Assign and Unassign are idempotent; `Roles` of an unknown user returns an empty list.
- B3. `a.AssignRole` / `a.UnassignRole` return `ErrUnknownRole` for a role not in `RolePermissions`. A stored role that is later removed from config grants nothing.
- B4. Cookie: roles are read from the store on every request (a third read), so a revoked role takes effect on the next request. JWT: roles are read at login and refresh and signed into the `roles` claim; a revoked role stays in a token until it expires (`AccessTTL`, 15 min by default). Documented on `AssignRole` / `UnassignRole`.
- B5. `Require*` read the identity from the context, so they go inside `Authenticate`. Without an identity they fail closed with `401`. A denial returns `403 {"error":"forbidden"}` and is logged at Warn with `user_id`, method, path and the requirement.
- B6. `Require*` panic at wiring time when called with no names, with a role not in `RolePermissions`, or with a permission no role grants. A typo would otherwise deny everyone silently; this mirrors `http.ServeMux` panicking on bad patterns.
- B7. `a.Can(ctx, perm)` returns false when the context carries no identity.

## Seams under test (confirmed 2026-11-07)

| Seam | Catches | Misses |
|------|---------|--------|
| `a.Require*` inside `a.Authenticate` via `httptest`, per strategy | any-of vs all-of, 403 vs 401, role revoked takes effect (cookie: next request; JWT: after refresh), forged `roles` claim rejected by the signature | Store-specific failures |
| `a.Can` | Permission resolution from roles, unknown stored roles grant nothing, no identity → false | HTTP wiring |
| `a.Handler()` `/me` | Roles and permissions in the JSON | — |
| `goauth.New` and `Require*` wiring | Invalid `RolePermissions`, missing `Roles` store, `Require*` panics (B6), `ErrUnknownRole` | Runtime behaviour |
| `storetest.TestRoleStore` | Any adapter violating the port (idempotent assign/unassign, per-user isolation) | Adapter-specific failures |

## Tasks

- [x] T1 S1: `RoleStore` port, contract suite, memory adapter. Route: inline.
- [x] T2 S1: `Config` RBAC fields, validation, `AssignRole` / `UnassignRole`. Route: inline.
- [x] T3 S1 S5 S6: `Identity.Roles` for both strategies (cookie lookup, JWT claim at login and refresh). Route: inline.
- [x] T4 S2 S3 S4: `Require*` middleware and `a.Can`. Route: inline.
- [x] T5 S7: `/me` with roles and permissions; README and example. Route: inline.

## Log

- L1 (2026-11-07) User, on the RBAC model: "con el rol hibrido, me parece bien que tenga que haber una pr para controlar los permisos y que alguien los acepte, me parece lo mas natural entre seguridad y control".
- L2 (2026-11-07) Route: all tasks inline; they form one dependent chain, so there is no writer trigger.
- L3 (2026-11-07) User approved B1–B7 and the seams: "si por ahora me vale".
- L4 (2026-11-07) T1: RED (`undefined: goauth.RoleStore`) → GREEN. The contract also pins that `Roles` returns a copy.
- L5 (2026-11-07) T2: RED (`unknown field Roles`) → GREEN. `AssignRole` also returns `ErrUserNotFound` for an unknown user, so no orphan assignments are stored.
- L6 (2026-11-07) T3/T4: RED (`RequirePermission undefined`) → GREEN. B1 corrected: with RBAC off, `Require*` panics (B6) instead of denying silently. Roles not declared in config are dropped when an `Identity` is built, from the store or from a token. A role-store failure fails closed (500).
- L7 (2026-11-07) API change: `Identity` gains `Roles []string`, so it is no longer comparable with `==`. Accepted pre-v1; two M1 tests now compare fields.
- L8 (2026-11-07) Mutations, each failing its named test: all-of as any-of (roles and permissions), missing identity fails open, roles not signed into the JWT, refresh ignores roles, cookie ignores roles, assigning an undeclared role, no panic on an unknown permission.
- L9 (2026-11-07) T5: RED (`/me` without roles) → GREEN. `/me` returns `roles` and `permissions` as sorted lists, empty rather than null. `/register` keeps its shape. README quickstart and `Example` show `Roles`, `RolePermissions` and `RequirePermission`; PRODUCT_SPEC.md records D15 and drops the open question.
- L10 (2026-11-07) Checks: `go test -race ./...` green; golangci-lint 0 issues; gosec 0 (2 existing `#nosec`); govulncheck 0 affecting.
- L11 (2026-11-07) `/code-review high 5cd5021..HEAD`: 9 findings, verified against the code.
  - Fixed, each with a RED test observed first where behaviour changed:
    - #1: `Require*` checked the caller's variadic slice, so reusing it after wiring bypassed the typo check. Arguments are now copied before validation.
    - #3: the `RolePermissions` godoc said `Require*` denies with RBAC off; it panics (B6).
    - #4: `Login` no longer loads roles. Only JWT login does, because it signs them, so a role-store outage no longer blocks cookie logins. Role checks still fail closed.
    - #6: `FromContext` returns a copy of `Roles`, so a handler cannot grant itself a role for later checks in the same request.
  - Refactored, covered by existing tests: #8, role and permission deduplication with sort + compact; #9, one `require` helper for the four constructors.
  - Not changed:
    - #2: `Identity` stops being comparable; accepted pre-v1 (L7).
    - #5: one role-store read per cookie request; deliberate (B4).
    - #7: race between `AssignRole` and deleting a user; go-auth-kit has no user deletion, and referential integrity belongs to the store adapter (M4).
  - Mutations after the fixes, each failing its test: all-of ignored, each all-of constructor as any-of, no argument copy (roles and permissions), no copy in `FromContext`, missing identity fails open, JWT login drops roles. Checks: `go test -race ./...` green, golangci-lint 0, gosec 0, govulncheck 0.
