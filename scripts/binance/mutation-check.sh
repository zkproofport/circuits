#!/bin/bash
# Prove that each refusal in a binance_attestation package's acceptance run is
# caused by the check it names.
#
#   scripts/binance/mutation-check.sh <package-dir> [fixture-regex]
#
# The engine is scripts/statement-signer/mutation-check.sh: ONE mutation per
# case on copies of the circuit and its libraries, and the named refusal
# fixture must then be ACCEPTED. Needs the acceptance run's fixtures
# (scripts/build.sh <package-dir>). Do not run two mutation checks at
# once: the copies have fixed names. The parser's own refusals (chain, type,
# length) are in coinbase-libs, which the engine does not copy.
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG="${1:-}"
case "$PKG" in
  binance-attestation) SIGNER=ios ;;
  binance-attestation-android) SIGNER=rkp ;;
  binance-attestation-android-factory) SIGNER=factory ;;
  *) echo "usage: $0 <package-dir> [fixture-regex]. Known: binance-attestation[-android[-factory]]." >&2; exit 1 ;;
esac
CASES=$(mktemp)
trap 'rm -f "$CASES"' EXIT
cat > "$CASES" <<'CASES'
# The holding statement (binance-libs/src/statement.nr)
replace~assert(same(statement, 16, circuit_tag),~assert(true | same(statement, 16, circuit_tag),~client_coinbase_tag
replace~assert(same(statement, 48, user_address),~assert(true | same(statement, 48, user_address),~client_wallet_mismatch
replace~assert(same(statement, 68, u64_be(attested_at)),~assert(true | same(statement, 68, u64_be(attested_at)),~timestamp_changed
replace~assert(same(statement, 76, u64_be(chain_id)),~assert(true | same(statement, 76, u64_be(chain_id)),~client_other_chain
replace~assert(same(statement, 84, token),~assert(true | same(statement, 84, token),~client_other_token
replace~assert(statement[136] == 1,~assert(true | (statement[136] == 1),~client_balance_zero
# The check must be "is one", not "is not zero".
replace~assert(statement[136] == 1,~assert(statement[136] != 0,~client_balance_two
replace~assert(same(statement, 137, request_digest),~assert(true | same(statement, 137, request_digest),~client_other_request
replace~assert(same(statement, 169, scope),~assert(true | same(statement, 169, scope),~client_other_scope
# The mint transaction (binance-libs/src/babt.nr)
delete~Mint transaction was not signed by this issuer key~tx_signed_by_other_key
delete~Mint transaction is not to the BABT contract~tx_wrong_contract
delete~Mint transaction does not call attest(address)~tx_revoke
delete~Calldata is not a bare attest(address) call~tx_extra_calldata
delete~Mint address has nonzero padding~tx_dirty_padding_first
# The padding loop's upper end.
replace~for i in 4..16 {~for i in 4..15 {~tx_dirty_padding_last
delete~BABT was minted to another wallet~tx_other_wallet
delete~Signer not in valid list~tx_unlisted_signer
delete~Signer not in valid list~wrong_signer_root
delete~Invalid user signature on the signed message~signature_from_other_message
CASES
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
