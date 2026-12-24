#!/bin/bash
# Run REAL BABT transactions through the circuit's mint check
# (binance-libs check_mint_tx).
#
#   scripts/binance/real-mint-check.sh <transactions.json>
#
# <transactions.json>: an array of eth_getTransactionByHash results from BNB
# Smart Chain, sent to the BABT contract. For each, real-mint.js rebuilds the
# signed bytes from the fields and requires their hash to be the transaction's,
# recovers the operator's public key, and writes one input file. Every
# attest(address) must be accepted for the wallet it names and refused for any
# other; every other call must be refused.
#
# The transactions name real holders, so they are an argument, not a committed
# fixture, and nothing printed here names a wallet or a hash. Everything is
# written to a temporary folder.
set -eu
unset NODE_OPTIONS

[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: $0 <transactions.json>" >&2; exit 1; }
INPUT="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
CIRCUITS=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
# shellcheck disable=SC1091
. "$CIRCUITS/scripts/lib/toolchain.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/src"
cat > "$WORK/Nargo.toml" <<TOML
[package]
name = "real_mint_check"
type = "bin"
[dependencies]
binance_libs = { path = "$CIRCUITS/binance-libs" }
TOML
cat > "$WORK/src/main.nr" <<'NOIR'
use binance_libs::babt::{check_mint_tx, TX_MAX_LEN};
fn main(
    wallet: [u8; 20],
    raw_transaction: [u8; TX_MAX_LEN],
    tx_length: u32,
    issuer_pubkey_x: [u8; 32],
    issuer_pubkey_y: [u8; 32],
) {
    check_mint_tx(wallet, raw_transaction, tx_length, issuer_pubkey_x, issuer_pubkey_y);
}
NOIR
node "$CIRCUITS/scripts/binance/real-mint.js" "$INPUT" "$WORK"

cd "$WORK"
OK=0
BAD=0
while IFS='~' read -r name want; do
  if nargo execute w --prover-name "$name" > "$name.log" 2>&1; then got=accept; else got=refuse; fi
  if [ "$want" = accept ] && [ "$got" = accept ]; then OK=$((OK + 1))
  elif [ "$want" != accept ] && [ "$got" = refuse ] && grep -qF "$want" "$name.log"; then OK=$((OK + 1))
  else echo "  FAILED   $name: wanted $want, got $got"; grep -m1 error: "$name.log" || true; BAD=$((BAD + 1)); fi
done < cases.txt
echo "  $(grep -c '~accept$' cases.txt) real mints to accept, $(grep -vc '~accept$' cases.txt) cases to refuse: $OK as expected, $BAD not"
[ "$OK" -gt 0 ] && [ "$BAD" -eq 0 ]
