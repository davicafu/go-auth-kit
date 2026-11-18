#!/usr/bin/env bash
# Runs every automated check of every module: format, vet, lint, gosec,
# govulncheck and the tests with the race detector. The store modules run
# against Postgres and Redis from compose.yaml (`docker compose up -d --wait`).
#
# Usage: scripts/check.sh            all modules
#        scripts/check.sh oauth ...  only those modules
set -uo pipefail

cd "$(dirname "$0")/.."
export PATH="$PATH:$(go env GOPATH)/bin"
export GOAUTH_TEST_POSTGRES_DSN="${GOAUTH_TEST_POSTGRES_DSN:-postgres://goauth:goauth@127.0.0.1:55433/goauth_test?sslmode=disable}"
export GOAUTH_TEST_REDIS_ADDR="${GOAUTH_TEST_REDIS_ADDR:-127.0.0.1:56379}"

modules=(. oauth passkey store/postgres store/redis adapters/gin
  examples/nethttp examples/chi examples/gin examples/echo examples/demo)
if [ $# -gt 0 ]; then modules=("$@"); fi

for tool in golangci-lint gosec govulncheck; do
  command -v "$tool" >/dev/null || { echo "missing $tool: see docs/VERIFY.md"; exit 2; }
done

# The store tests skip themselves without a database; here they must run.
if ! (exec 3<>/dev/tcp/127.0.0.1/55433) 2>/dev/null || ! (exec 3<>/dev/tcp/127.0.0.1/56379) 2>/dev/null; then
  echo "Postgres or Redis is not up: run docker compose up -d --wait"; exit 2
fi

failed=()
step() { # step <module> <name> <command...>
  local m=$1 name=$2; shift 2
  local out
  if out=$("$@" 2>&1); then
    printf '  ok    %s\n' "$name"
  else
    printf '  FAIL  %s\n%s\n' "$name" "$(echo "$out" | tail -20 | sed 's/^/        /')"
    failed+=("$m: $name")
  fi
}

echo "$(go version)"
for m in "${modules[@]}"; do
  echo "== $m"
  pushd "$m" >/dev/null || { failed+=("$m: missing"); continue; }
  step "$m" gofmt bash -c 'test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }'
  step "$m" "go vet" go vet ./...
  step "$m" golangci-lint golangci-lint run --enable errorlint,gosec,misspell,revive,unparam ./...
  step "$m" gosec gosec -quiet ./...
  step "$m" govulncheck govulncheck ./...
  step "$m" "go test -race" go test -race -count=1 ./...
  popd >/dev/null
done

echo
if [ ${#failed[@]} -eq 0 ]; then
  echo "ALL CHECKS PASSED (${#modules[@]} modules)"
else
  printf 'FAILED:\n'; printf '  %s\n' "${failed[@]}"; exit 1
fi
