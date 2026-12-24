#!/bin/bash
# Fixtures for binance_attestation (circuits/binance-attestation) and the
# synthetic-anchors copy they run in.
#
#   scripts/binance/make-fixtures.sh
#
# 1. Rebuilds binance-attestation-synthetic-anchors/ with
#    scripts/statement-signer/make-synthetic-anchors.sh: identical except the
#    signer's trust anchors, which become keys the generator holds.
# 2. Writes every fixture with
#    scripts/coinbase-attestation-v2/generate-prover-toml.js --circuit
#    binance_attestation; the wallet, the operator keys and the mint
#    transactions come from profile.js and are synthetic, so no key, env file
#    or network is needed. The real_* cases go to binance-attestation/test-vectors/.
set -eu
unset NODE_OPTIONS

CIRCUITS=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
PKG=binance-attestation
"$CIRCUITS/scripts/statement-signer/make-synthetic-anchors.sh" "$PKG"
rm -rf "$CIRCUITS/$PKG/test-vectors"
node "$CIRCUITS/scripts/coinbase-attestation-v2/generate-prover-toml.js" \
  --circuit binance_attestation \
  --synthetic-dir "$CIRCUITS/$PKG-synthetic-anchors" --real-dir "$CIRCUITS/$PKG"
