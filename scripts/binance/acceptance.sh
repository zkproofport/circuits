#!/bin/bash
# The acceptance run of binance-attestation; its scripts/post-build.sh forwards
# here, so `scripts/build.sh binance-attestation` runs it:
#   1. the Noir tests of the libraries its checks live in;
#   2. the synthetic-anchors copy and every fixture (make-fixtures.sh);
#   3. scripts/action-circuit-acceptance.sh on that copy, with real proofs;
#   4. the cases that must run against the package's REAL anchors.
# Exits non-zero when any step fails.
set -u
unset NODE_OPTIONS

CIRCUITS=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
SCRIPTS="$CIRCUITS/scripts"
PKG=binance-attestation
LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT

echo "Library tests:"
"$SCRIPTS/test.sh" binance-libs coinbase-libs app-attest-libs statement-signer | sed 's/^/  /'
[ "${PIPESTATUS[0]}" -eq 0 ] || { echo "  library tests failed" >&2; exit 1; }

echo ""
echo "Synthetic-anchors copy and fixtures:"
"$SCRIPTS/binance/make-fixtures.sh" > "$LOG" 2>&1 || { tail -20 "$LOG" >&2; exit 1; }
echo "  $(grep -c '^wrote' "$LOG") fixture files written"

FAILED=0
"$SCRIPTS/action-circuit-acceptance.sh" "$PKG-synthetic-anchors" || FAILED=1
"$SCRIPTS/coinbase-attestation-v2/real-anchors-check.sh" "$PKG" || FAILED=1
exit $FAILED
