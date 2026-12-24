#!/bin/bash
# Fixtures for binance_attestation and the synthetic-anchors copy they run in.
#
#   scripts/binance/make-fixtures.sh <package-dir>
#     binance-attestation                  iPhone App Attest / AI server signer
#     binance-attestation-android          Android Remote Key Provisioning chain
#     binance-attestation-android-factory  Android factory chain + Play Integrity
#
# 1. Rebuilds <package-dir>-synthetic-anchors/ with
#    scripts/statement-signer/make-synthetic-anchors.sh: identical except the
#    signer's trust anchors, which become keys the generator holds.
# 2. Writes every fixture with the statement-signer generators
#    (scripts/coinbase-attestation-v2/ for the iPhone and the server,
#    scripts/coinbase-attestation-v2-android/ for Android), run with
#    --circuit binance_attestation; the wallet, the operator keys and the mint
#    transactions come from profile.js and are synthetic, so no key, env file
#    or network is needed. The real_* cases go to <package-dir>/test-vectors/.
#
# Do not run two of these at once: every run rebuilds the shared
# statement-signer-synthetic-anchors/.
set -eu
unset NODE_OPTIONS

CIRCUITS=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
PKG="${1:-}"
case "$PKG" in
  binance-attestation)                 GENERATOR=coinbase-attestation-v2;         SIGNER=() ;;
  binance-attestation-android)         GENERATOR=coinbase-attestation-v2-android; SIGNER=(--signer rkp) ;;
  binance-attestation-android-factory) GENERATOR=coinbase-attestation-v2-android; SIGNER=(--signer factory) ;;
  *)
    echo "usage: $0 <package-dir> (got '$PKG'). Known: binance-attestation[-android[-factory]]." >&2
    exit 1 ;;
esac
"$CIRCUITS/scripts/statement-signer/make-synthetic-anchors.sh" "$PKG"
rm -rf "$CIRCUITS/$PKG/test-vectors"
node "$CIRCUITS/scripts/$GENERATOR/generate-prover-toml.js" \
  --circuit binance_attestation ${SIGNER[@]+"${SIGNER[@]}"} \
  --synthetic-dir "$CIRCUITS/$PKG-synthetic-anchors" --real-dir "$CIRCUITS/$PKG"
