#!/bin/bash
# Prove that each refusal in a GIWA Sepolia credential circuit v2 acceptance
# run is caused by the check it names.
#
#   scripts/giwa-v2/mutation-check.sh <package-dir> [fixture-regex]
#     e.g. giwa-attestation-v2, dojang-playground-v2-android-factory
#
# The engine is scripts/statement-signer/mutation-check.sh: it copies the
# package's synthetic-anchors circuit and its libraries (giwa-v2-libs among
# them) to `-mutant` siblings, applies ONE mutation, and requires the named
# refusal fixture to be ACCEPTED by the mutant. The statement asserts are
# neutralised with replace mutations because giwa-v2-libs/src/statement.nr's
# own tests carry the same messages (a delete would match them too).
#
# Needs the synthetic-anchors copy and its fixtures: scripts/giwa-v2/make-fixtures.sh
# <package-dir>, then scripts/action-circuit-acceptance.sh <package-dir>-synthetic-anchors
# (it derives wrong_signer_root.toml). The engine's mutant folders have fixed
# names, so run one package at a time.
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG="${1:-}"
case "$PKG" in
  giwa-attestation-v2|dojang-playground-v2) SIGNER=ios ;;
  giwa-attestation-v2-android|dojang-playground-v2-android) SIGNER=rkp ;;
  giwa-attestation-v2-android-factory|dojang-playground-v2-android-factory) SIGNER=factory ;;
  *) echo "usage: $0 <package-dir> [fixture-regex]. Known: giwa-attestation-v2[-android[-factory]], dojang-playground-v2[-android[-factory]]." >&2; exit 1 ;;
esac
CASES=$(mktemp)
trap 'rm -f "$CASES"' EXIT
cat > "$CASES" <<'CASES'
# The status statement (giwa-v2-libs/src/statement.nr)
replace~assert(same(statement, 16, circuit_tag),~assert(true | same(statement, 16, circuit_tag),~client_coinbase_tag
replace~assert(same(statement, 48, user_address),~assert(true | same(statement, 48, user_address),~client_wallet_mismatch
replace~assert(same(statement, 68, u64_be(attested_at)),~assert(true | same(statement, 68, u64_be(attested_at)),~timestamp_changed
replace~assert(same(statement, 76, schema),~assert(true | same(statement, 76, schema),~client_sibling_schema
replace~assert(same(statement, 108, attester),~assert(true | same(statement, 108, attester),~client_sibling_attester
replace~assert(statement[160] == 0,~assert(true | (statement[160] == 0),~client_revoked
replace~assert(same(statement, 161, request_digest),~assert(true | same(statement, 161, request_digest),~client_other_request
replace~assert(same(statement, 193, scope),~assert(true | same(statement, 193, scope),~client_other_scope
replace~assert((expiration == 0) | (expiration > attested_at),~assert(true,~expired_one_second_before
# The boundary: a record whose expiry IS the lookup time is expired.
replace~(expiration > attested_at)~(expiration >= attested_at)~expired_at_attested_at
CASES
case "$PKG" in
  giwa-attestation-v2*)
    echo 'delete~Signer not in valid list~wrong_signer_root' >> "$CASES" ;;
  dojang-playground-v2*)
    cat >> "$CASES" <<'CASES'
# The issuance transaction (giwa-v2-libs/src/dojang.nr)
delete~Issuance transaction was not signed by this wallet~tx_other_signer
delete~Transaction is not to the Playground faucet~tx_wrong_contract
CASES
    ;;
esac
case "$SIGNER" in
  ios)
    cat >> "$CASES" <<'CASES'
# Who signed it (statement-signer/src/lib.nr, the iPhone/server signer)
replace~        std::ecdsa_secp256r1::verify_signature(key_x, key_y, statement_sig, digest),~        true | std::ecdsa_secp256r1::verify_signature(key_x, key_y, statement_sig, digest),~server_other_key
CASES
    ;;
  rkp|factory)
    cat >> "$CASES" <<'CASES'
# Who signed it (statement-signer/src/lib.nr, the Android signers)
replace~    assert(ncl == P, "Key belongs to another app");~    assert(true, "Key belongs to another app");~other_package
CASES
    ;;
esac
"$SCRIPT_DIR/../statement-signer/mutation-check.sh" "$PKG" "$CASES" "${2:-}"
