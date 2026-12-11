#!/bin/bash
# Fixtures for the GIWA Sepolia credential circuits v2 -- giwa_attestation and
# dojang_playground with the status statement (revoked byte + expiry) bound
# in-circuit -- and the synthetic-anchors copy each runs in.
#
#   scripts/giwa-v2/make-fixtures.sh <package-dir>
#     giwa-attestation-v2                     iPhone App Attest / AI server signer
#     giwa-attestation-v2-android             Android Remote Key Provisioning chain
#     giwa-attestation-v2-android-factory     Android factory chain + Play Integrity
#     dojang-playground-v2, dojang-playground-v2-android, dojang-playground-v2-android-factory
#
# 1. Rebuilds circuits/<package-dir>-synthetic-anchors/ (and the shared
#    statement-signer-synthetic-anchors/ library copy) with
#    scripts/statement-signer/make-synthetic-anchors.sh: identical except the
#    trust anchors, which become keys the generators hold. Compiled, vk written.
# 2. Writes every fixture with the Coinbase v2 generators, run with
#    --circuit giwa_attestation | dojang_playground (profiles in profiles.js):
#      iPhone/server  scripts/coinbase-attestation-v2/generate-prover-toml.js
#      Android        scripts/coinbase-attestation-v2-android/generate-prover-toml.js --signer rkp|factory
#    Acceptance and refusal cases go into the synthetic-anchors copy; the
#    real_* cases (real anchors) into <package-dir>/test-vectors/.
#
# The issuance half is the v1 package's real GIWA Sepolia fixture:
#   giwa_attestation   giwa-attestation/Prover.toml (attestAccount tx
#                      0x961ac707...78f7, scripts/giwa-poc/make-fixtures.sh)
#   dojang_playground  dojang-playground/Prover.toml (legacy payAndIssueEAS tx),
#                      Prover.no-action.toml (EIP-1559 tx) and test-vectors/tx_*.toml
#                      (signed, never sent), from scripts/dojang-playground/make-fixtures.sh
# Each is rebuilt with its own script when missing (that needs GIWA_SEPOLIA_RPC_URL).
#
# The wallet is 0x5A3E649208Ae15ec52496c1Ae23b2Ff89Ac02f0c, the attested
# test wallet: ATTESTED_WALLET_KEY in the environment or in
# circuits/.env.development (the key the v1 fixtures use). Not PRIVATE_KEY:
# that is the deployer, rotated on 2026-12-11; this test wallet's key is
# public and controls nothing, which is fine for fixtures. It reaches the generator
# through the environment and is never printed; the generator refuses a key
# for another wallet than the v1 fixture's.
#
# Do not run two of these (or two acceptance runs of statement-signer
# circuits) at the same time: every run rebuilds the shared
# statement-signer-synthetic-anchors/ with rm -rf.
set -eu
unset NODE_OPTIONS

CIRCUITS=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
PKG="${1:-}"
case "$PKG" in
  giwa-attestation-v2)                  CIRCUIT_ID=giwa_attestation;  SIGNER=ios ;;
  giwa-attestation-v2-android)          CIRCUIT_ID=giwa_attestation;  SIGNER=rkp ;;
  giwa-attestation-v2-android-factory)  CIRCUIT_ID=giwa_attestation;  SIGNER=factory ;;
  dojang-playground-v2)                 CIRCUIT_ID=dojang_playground; SIGNER=ios ;;
  dojang-playground-v2-android)         CIRCUIT_ID=dojang_playground; SIGNER=rkp ;;
  dojang-playground-v2-android-factory) CIRCUIT_ID=dojang_playground; SIGNER=factory ;;
  *)
    echo "usage: $0 <package-dir> (got '$PKG'). Known: giwa-attestation-v2[-android[-factory]], dojang-playground-v2[-android[-factory]]." >&2
    exit 1
    ;;
esac
REAL="$CIRCUITS/$PKG"
SYN="$CIRCUITS/$PKG-synthetic-anchors"
ENV_FILE="$CIRCUITS/.env.development"

case "$CIRCUIT_ID" in
  giwa_attestation)
    V1="$CIRCUITS/giwa-attestation"
    V1_FIXTURES="$CIRCUITS/scripts/giwa-poc/make-fixtures.sh"
    NEEDED=("$V1/Prover.toml")
    EXTRA=()
    ;;
  dojang_playground)
    V1="$CIRCUITS/dojang-playground"
    V1_FIXTURES="$CIRCUITS/scripts/dojang-playground/make-fixtures.sh"
    NEEDED=("$V1/Prover.toml" "$V1/Prover.no-action.toml" "$V1/test-vectors/short_scalar.toml")
    for v in other_signer wrong_contract wrong_selector extra_calldata wrong_chain no_chain type_1 length_overstated; do
      NEEDED+=("$V1/test-vectors/tx_$v.toml")
    done
    EXTRA=(--dojang-no-action "$V1/Prover.no-action.toml" --dojang-vectors "$V1/test-vectors")
    ;;
  *) echo "no issuance fixture recipe for $CIRCUIT_ID" >&2; exit 1 ;;
esac

if [ -z "${ATTESTED_WALLET_KEY:-}" ]; then
  [ -f "$ENV_FILE" ] || { echo "no wallet key: set ATTESTED_WALLET_KEY or provide circuits/.env.development (ATTESTED_WALLET_KEY)" >&2; exit 1; }
  ATTESTED_WALLET_KEY=$(grep -E '^ATTESTED_WALLET_KEY=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '"'"'")
  [ -n "$ATTESTED_WALLET_KEY" ] || { echo "ATTESTED_WALLET_KEY missing from $ENV_FILE" >&2; exit 1; }
fi
export ATTESTED_WALLET_KEY

for f in "${NEEDED[@]}"; do
  if [ ! -f "$f" ]; then
    echo "${f#"$CIRCUITS"/} missing -- rebuilding the v1 fixtures with ${V1_FIXTURES#"$CIRCUITS"/}"
    "$V1_FIXTURES"
    break
  fi
done
for f in "${NEEDED[@]}"; do
  [ -f "$f" ] || { echo "${V1_FIXTURES#"$CIRCUITS"/} did not write ${f#"$CIRCUITS"/}" >&2; exit 1; }
done

# ---- 1. the synthetic-anchors copy -------------------------------------------
"$CIRCUITS/scripts/statement-signer/make-synthetic-anchors.sh" "$PKG"

# ---- 2. fixtures -------------------------------------------------------------
rm -rf "$REAL/test-vectors"
case "$SIGNER" in
  ios)
    env -u NODE_OPTIONS node "$CIRCUITS/scripts/coinbase-attestation-v2/generate-prover-toml.js" \
      --circuit "$CIRCUIT_ID" --coinbase "$V1/Prover.toml" ${EXTRA[@]+"${EXTRA[@]}"} \
      --synthetic-dir "$SYN" --real-dir "$REAL"
    ;;
  rkp|factory)
    env -u NODE_OPTIONS node "$CIRCUITS/scripts/coinbase-attestation-v2-android/generate-prover-toml.js" \
      --circuit "$CIRCUIT_ID" --coinbase "$V1/Prover.toml" ${EXTRA[@]+"${EXTRA[@]}"} --signer "$SIGNER" \
      --synthetic-dir "$SYN" --real-dir "$REAL"
    ;;
  *) echo "unknown signer $SIGNER" >&2; exit 1 ;;
esac
