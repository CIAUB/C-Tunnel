#!/usr/bin/env bash
# Isolated standard-carrier stress matrix. No network interfaces except lo.
set -euo pipefail
cd "$(dirname "$0")/../.."
# One optional argument selects go test's -run expression.
pattern=${1:-'^(TestStressStandardDualStack|TestStressAdditionalL4|TestStressCarrierSwitch|TestStressIPv6CarrierSwitch)$'}
unshare -Urn sh -ec '
  ip link set lo up
  ip addr add 127.0.0.2/32 dev lo
  for suffix in 1 2 11 12 21 22; do
    ip -6 addr add "2001:db8::${suffix}/128" dev lo nodad
  done
  exec go test -count=1 -tags stress -v -timeout 45m -run "$1" ./pkg/l4
' sh "$pattern"
