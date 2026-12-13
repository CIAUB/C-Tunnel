#!/usr/bin/env bash
# Builds disposable test binaries only. Run as a regular Linux user from the repository.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo"
if [[ "$(id -u)" == 0 ]]; then
    echo 'Start as a regular user; the test creates its own user namespace.' >&2
    exit 2
fi
CT_MATRIX_DIR="$(mktemp -d)"
export CT_MATRIX_DIR
trap 'rm -rf -- "$CT_MATRIX_DIR"' EXIT
go build -tags stress -o "$CT_MATRIX_DIR/matrix-fixture" ./tests/kernelstress
go build -o "$CT_MATRIX_DIR/matrix-engine" ./cmd/ctunnel-engine
"$CT_MATRIX_DIR/matrix-fixture" prepare "$CT_MATRIX_DIR/kc" > "$CT_MATRIX_DIR/kernel-configs.tsv"
if [[ "${CT_MATRIX_BROWSER:-0}" == 1 ]]; then
    go test -c -tags browser -o "$CT_MATRIX_DIR/matrix-browser.test" ./pkg/webpanel
fi
result=0
unshare -Urnmpf --mount-proc python3 tests/kernelstress/matrix.py "$@" || result=$?
if [[ -f "$CT_MATRIX_DIR/kernel-browser.log" ]]; then
    cat "$CT_MATRIX_DIR/kernel-browser.log" >&2
fi
exit "$result"
