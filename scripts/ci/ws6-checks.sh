#!/usr/bin/env bash
set -euo pipefail
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly GOTELEMETRY=off
: "${RUNNER_TEMP:?explicit disposable output required}"
: "${IU_WS6_CANDIDATE_SHA:?exact candidate required}"
test "$(git rev-parse HEAD)" = "$IU_WS6_CANDIDATE_SHA"
test "$(go env GOVERSION)" = go1.26.5
test "$(go env GOOS)" = linux
git log -1 --format='WS6 tested commit: %H%nWS6 tested tree: %T'
python3 scripts/ci/iu-source-boundary.py
python3 scripts/ci/iu-module-pin.py cdc106ab795623e41e2fe42a73c598c782e5c8de --download
python3 scripts/ci/iu-secret-scan.py
test -z "$(gofmt -l internal/releasequalification internal/localexecutor/registry/release_requirements_read.go internal/localexecutor/registry/release_requirements_linux_test.go tools/check-v3-release-requirements)"
for mode in native cgo-free race; do
  flags=()
  if test "$mode" = race; then flags=(-race); fi
  if test "$mode" = cgo-free; then export CGO_ENABLED=0; else export CGO_ENABLED=1; fi
  go test -p 1 -count=1 -timeout=10m "${flags[@]}" -json ./internal/releasequalification ./tools/check-v3-release-requirements ./internal/localexecutor/registry -run '^TestIUWS6' | tee "$RUNNER_TEMP/ws6-$mode.json"
  python3 scripts/ci/iu-json-events.py scripts/ci/ws6-required-tests.txt "$RUNNER_TEMP/ws6-$mode.json"
done
go vet -p 1 ./internal/releasequalification ./tools/check-v3-release-requirements ./internal/localexecutor/registry
go build -p 1 -o "$RUNNER_TEMP/ws6-evaluator" ./tools/check-v3-release-requirements
go build -p 1 ./internal/releasequalification ./internal/localexecutor/registry
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -p 1 -trimpath -o "$RUNNER_TEMP/ws6-evaluator-linux-$arch" ./tools/check-v3-release-requirements
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -p 1 -trimpath -c ./internal/releasequalification -o "$RUNNER_TEMP/ws6-evaluator-linux-$arch.test"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -p 1 -trimpath -c ./internal/localexecutor/registry -o "$RUNNER_TEMP/ws6-readiness-linux-$arch.test"
  go version -m "$RUNNER_TEMP/ws6-evaluator-linux-$arch"
done
git diff --exit-code -- go.mod go.sum
python3 scripts/ci/iu-source-boundary.py
