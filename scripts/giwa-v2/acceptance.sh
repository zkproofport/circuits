#!/bin/bash
# The acceptance run of one GIWA Sepolia credential circuit v2 package.
#
#   scripts/giwa-v2/acceptance.sh <package-dir>     e.g. giwa-attestation-v2, dojang-playground-v2-android
#
# <package-dir>/scripts/post-build.sh forwards here (the one path
# scripts/build.sh looks for), so `scripts/build.sh <package-dir>` runs it:
#   1. the Noir tests of the libraries the package's checks live in
#      (giwa-v2-libs: the status statement and the issuance; the signer's own);
#   2. the synthetic-anchors copy and every fixture (make-fixtures.sh);
#   3. scripts/action-circuit-acceptance.sh on that copy: both request modes,
#      every signer kind, every statement and transaction refusal, real proofs;
#   4. the cases that must run against the package's REAL anchors.
# Exits non-zero when any step fails. Do not run two at once (make-fixtures.sh).
set -u
unset NODE_OPTIONS

CIRCUITS=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
SCRIPTS="$CIRCUITS/scripts"
# shellcheck disable=SC1091
. "$SCRIPTS/lib/toolchain.sh"
PKG="${1:-}"
case "$PKG" in
  giwa-attestation-v2|dojang-playground-v2)
    SIGNER=ios; LIBS="giwa-v2-libs app-attest-libs statement-signer" ;;
  giwa-attestation-v2-android|dojang-playground-v2-android)
    SIGNER=rkp; LIBS="giwa-v2-libs android-key-attestation statement-signer" ;;
  giwa-attestation-v2-android-factory|dojang-playground-v2-android-factory)
    SIGNER=factory; LIBS="giwa-v2-libs android-key-attestation play-integrity statement-signer" ;;
  *)
    echo "usage: $0 <package-dir> (got '$PKG'). Known: giwa-attestation-v2[-android[-factory]], dojang-playground-v2[-android[-factory]]." >&2
    exit 1 ;;
esac
LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT

echo "Library tests:"
# shellcheck disable=SC2086
"$SCRIPTS/test.sh" $LIBS | sed 's/^/  /'
[ "${PIPESTATUS[0]}" -eq 0 ] || { echo "  library tests failed" >&2; exit 1; }

echo ""
echo "Synthetic-anchors copy and fixtures:"
"$SCRIPTS/giwa-v2/make-fixtures.sh" "$PKG" > "$LOG" 2>&1 || { tail -20 "$LOG" >&2; exit 1; }
grep -E "synthetic-anchors copy:" "$LOG" | sed 's/^/  /'
echo "  $(grep -c '^wrote' "$LOG") fixture files written"

"$SCRIPTS/action-circuit-acceptance.sh" "$PKG-synthetic-anchors"
ACCEPTANCE=$?

FAILED=0
case "$SIGNER" in
  ios)
    "$SCRIPTS/coinbase-attestation-v2/real-anchors-check.sh" "$PKG" || FAILED=$((FAILED + 1))
    ;;
  rkp|factory)
    echo "Real circuit (Google's anchors as committed):"
    cd "$CIRCUITS/$PKG"
    real_refuse() {
      local name="$1" expected="$2"
      if nargo execute "witness_${name}" --prover-name "test-vectors/${name}" > "test-vectors/${name}.log" 2>&1; then
        echo "  FAILED   $name  (the circuit ACCEPTED something it must refuse)"; FAILED=$((FAILED + 1))
      elif grep -qF "$expected" "test-vectors/${name}.log"; then
        echo "  ok       $name  -> $expected"
      else
        echo "  FAILED   $name  (refused, but not for the stated reason; wanted: $expected)"
        grep -m1 "error:" "test-vectors/${name}.log" | sed 's/^/           got:    /'
        FAILED=$((FAILED + 1))
      fi
    }
    if [ "$SIGNER" = rkp ]; then
      real_refuse real_synthetic_root         "Droid CA2 is not signed by the pinned Google root"
      real_refuse real_google_chain_other_app "Key belongs to another app"
    else
      real_refuse real_synthetic_root                 "RSA root is not Google's"
      real_refuse real_google_factory_chain_other_app "Key belongs to another app"
    fi
    ;;
esac

[ "$ACCEPTANCE" -eq 0 ] && [ "$FAILED" -eq 0 ]
