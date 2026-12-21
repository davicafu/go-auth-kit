# Releasing

Tagging and pushing are done by a maintainer; nothing here runs automatically.

## Modules

Every module is tagged with the same version. A nested module's tag is prefixed with its directory.

| Module | Tag for v1.0.0 |
|---|---|
| `github.com/davicafu/go-auth-kit` | `v1.0.0` |
| `github.com/davicafu/go-auth-kit/oauth` | `oauth/v1.0.0` |
| `github.com/davicafu/go-auth-kit/passkey` | `passkey/v1.0.0` |
| `github.com/davicafu/go-auth-kit/store/postgres` | `store/postgres/v1.0.0` |
| `github.com/davicafu/go-auth-kit/store/redis` | `store/redis/v1.0.0` |
| `github.com/davicafu/go-auth-kit/adapters/gin` | `adapters/gin/v1.0.0` |

The `examples/*` modules are not tagged: they are documentation, not APIs.

## Steps

1. Build and test with a Go release that has no known standard-library vulnerability (`govulncheck` reports none in the standard library).
2. In every module, run `go test -race ./...` (Postgres and Redis from `compose.yaml` for the store modules), `golangci-lint run`, `gosec ./...` and `govulncheck ./...`.
3. Move the `[Unreleased]` entry of [CHANGELOG.md](../CHANGELOG.md) under the version and date.
4. Tag the core: `git tag v1.0.0`, and push the tag.
5. In each nested module, replace the development requirement on the core: drop `replace github.com/davicafu/go-auth-kit => ...` and require `github.com/davicafu/go-auth-kit v1.0.0`. Without this, users cannot resolve the core's `v0.0.0-...` placeholder version. Run `go mod tidy`, test, and commit.
6. Tag each nested module at that commit (table above) and push the tags.
7. Check from a clean module that `go get github.com/davicafu/go-auth-kit/<module>@v1.0.0` resolves and builds.
8. Restore the `replace` lines on the development branch only if local development across modules needs them again.
