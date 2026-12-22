#!/usr/bin/env bash
set -euo pipefail
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly GOTELEMETRY=off
: "${RUNNER_TEMP:?IU checks require an explicit disposable output directory}"
baseline=cdc106ab795623e41e2fe42a73c598c782e5c8de
test "$(go env GOVERSION)" = go1.26.5
test "$(go env GOOS)" = linux
python3 -B -m unittest discover -s scripts/ci -p 'test_iu_*.py' -v
python3 scripts/ci/iu-source-boundary.py
python3 scripts/ci/iu-module-pin.py "$baseline" --download
python3 scripts/ci/iu-secret-scan.py
mapfile -t files < <(git diff --name-only --diff-filter=AM "$baseline" HEAD -- '*.go')
test "${#files[@]}" -gt 0
test -z "$(gofmt -l "${files[@]}")"
for mode in native cgo-free race; do
  flags=()
  if test "$mode" = race; then flags=(-race); fi
  if test "$mode" = cgo-free; then export CGO_ENABLED=0; else export CGO_ENABLED=1; fi
  go test -p 1 -count=1 -timeout=10m "${flags[@]}" -json ./internal/localexecutor/registry -run '^Test(IUWS4Closure|IUWS402ProductRead)' | tee "$RUNNER_TEMP/iu-$mode.json"
  python3 scripts/ci/iu-json-events.py scripts/ci/iu-required-tests.txt "$RUNNER_TEMP/iu-$mode.json"
done
# Existing mandatory steps still execute all Go tests/vet, entrypoint builds,
# Linux amd64/arm64 compilation, old C10 records and both fixed interop baselines.
git diff --exit-code -- go.mod go.sum
python3 scripts/ci/iu-source-boundary.py
