#!/usr/bin/env bash
# Publish the source of a verifier that is ALREADY deployed and recorded, and
# of the libraries it links, on the chain's Blockscout explorer.
#
#   scripts/verify-on-explorer.sh <network> <RecordName> [<RecordName>...]
#   scripts/verify-on-explorer.sh giwa-sepolia GiwaAttestation DojangPlayground
#
# Reads deployments/<chainId>/<RecordName>.json: the verifier address, the
# source it was deployed from (`deployedFrom`) and each linked library's
# address. Each library is verified from that same .sol (bb's verifier source
# carries the library code), then the verifier with every library linked.
# Compiler settings come from foundry.toml, the ones the deploy used.
#
# Why a separate script: deploy_verifier.sh verifies on Etherscan chains while
# deploying, and GIWA's explorer is Blockscout, which the deploy left
# unverified (2026-11-27: the GIWA Sepolia verifiers had bytecode only).
#
# Networks: giwa-sepolia (Blockscout). Loads .env.development for the explorer
# URL and RPC. Sends no transaction and needs no key.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CIRCUITS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$CIRCUITS_DIR"

NETWORK="${1:-}"
shift || true
if [ -z "$NETWORK" ] || [ "$#" -eq 0 ]; then
    echo "Usage: $0 <network> <RecordName> [<RecordName>...]" >&2
    exit 2
fi

ENV_FILE="$CIRCUITS_DIR/.env.development"
[ -f "$ENV_FILE" ] || { echo "No $ENV_FILE" >&2; exit 1; }
# shellcheck disable=SC1090
set -a; . "$ENV_FILE"; set +a

case "$NETWORK" in
    giwa-sepolia)
        CHAIN_ID=91342
        RPC_URL="${GIWA_SEPOLIA_RPC_URL:-}"
        EXPLORER="${GIWA_SEPOLIA_EXPLORER_URL:-}"
        ;;
    *)
        echo "Unknown network '$NETWORK'. Known: giwa-sepolia." >&2
        exit 2
        ;;
esac
[ -n "$RPC_URL" ] || { echo "RPC URL for $NETWORK is not set in $ENV_FILE" >&2; exit 1; }
[ -n "$EXPLORER" ] || { echo "Explorer URL for $NETWORK is not set in $ENV_FILE" >&2; exit 1; }
EXPLORER="${EXPLORER%/}"
VERIFIER_URL="$EXPLORER/api/"

# Prints "address sol" then one "Lib address" line per library.
read_record() {
    python3 - "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
for key in ("address", "deployedFrom", "libraries"):
    if key not in r:
        sys.exit(f"{sys.argv[1]} has no '{key}'")
print(r["address"], r["deployedFrom"])
for name, lib in sorted(r["libraries"].items()):
    print(name, lib["address"])
PY
}

has_code() {
    local code
    code=$(cast code "$1" --rpc-url "$RPC_URL" 2>/dev/null || true)
    [ -n "$code" ] && [ "$code" != "0x" ]
}

# Blockscout answers "already verified" for a contract another run published;
# that is success, anything else is a failure to report.
verify_one() {
    local addr="$1" target="$2"; shift 2
    local out status=0
    out=$(forge verify-contract "$addr" "$target" \
        --chain-id "$CHAIN_ID" \
        --verifier blockscout --verifier-url "$VERIFIER_URL" \
        --watch "$@" 2>&1) || status=$?
    if [ "$status" -eq 0 ] || echo "$out" | grep -qi "already verified"; then
        echo "  verified: $target at $addr -> $EXPLORER/address/$addr?tab=contract"
        return 0
    fi
    echo "$out" >&2
    echo "  FAILED: $target at $addr" >&2
    return 1
}

failed=0
for NAME in "$@"; do
    RECORD="deployments/$CHAIN_ID/$NAME.json"
    [ -f "$RECORD" ] || { echo "No record $RECORD" >&2; failed=1; continue; }
    # A read loop, not mapfile: macOS ships bash 3.2, which has no mapfile.
    LINES=()
    while IFS= read -r line; do LINES+=("$line"); done < <(read_record "$RECORD")
    [ "${#LINES[@]}" -gt 0 ] || { echo "Could not read $RECORD" >&2; failed=1; continue; }
    read -r ADDR SOL <<< "${LINES[0]}"
    [ -f "$SOL" ] || { echo "$RECORD names $SOL, which is not in the repository" >&2; failed=1; continue; }
    has_code "$ADDR" || { echo "No code at $ADDR ($RECORD)" >&2; failed=1; continue; }
    echo "$NAME ($SOL)"
    LINK=()
    for line in "${LINES[@]:1}"; do
        read -r LIB LIB_ADDR <<< "$line"
        has_code "$LIB_ADDR" || { echo "No code at $LIB_ADDR ($LIB, $RECORD)" >&2; failed=1; continue 2; }
        verify_one "$LIB_ADDR" "$SOL:$LIB" || failed=1
        LINK+=(--libraries "$SOL:$LIB:$LIB_ADDR")
    done
    verify_one "$ADDR" "$SOL:HonkVerifier" "${LINK[@]}" || failed=1
done
exit "$failed"
