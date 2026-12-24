#!/bin/bash
# Gate count and dyadic size of one circuit or probe directory, with the
# pinned toolchain. Deterministic (no timing), so it is safe on a loaded
# machine.
#
#   scripts/measure-gates.sh <dir> [<dir> ...]     e.g. _probes/android-key-attestation/chain-only
#
# Prints, per directory:
#   circuit_size   `bb gates` circuit_size (gates incl. lookup tables)
#   acir_opcodes   `bb gates` acir_opcodes
#   dyadic         2^k, k = the first 32-byte field of `bb write_vk -t evm`'s vk
#                  (log2 of the proving size: 2^20 and 2^21 differ ~2x in
#                  phone memory, and 2^21's .srs is 134 MB, over GitHub's
#                  100 MiB file limit)
# Recompiles <dir>/target/<package>.json; the key goes to a temporary folder.
set -eu

[ $# -ge 1 ] || { echo "usage: $0 <circuit-dir> [...]" >&2; exit 1; }
CIRCUITS=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
# shellcheck disable=SC1091
# nargo and bb from the versioned folders toolchain.env pins (never PATH).
. "$CIRCUITS/scripts/lib/toolchain.sh"

# Outside the circuit: a key left under target/ would be committed with it.
VK=$(mktemp -d)
trap 'rm -rf "$VK"' EXIT

for arg in "$@"; do
  d=$(cd "$CIRCUITS" && cd "$arg" && pwd)
  [ -f "$d/Nargo.toml" ] || { echo "$arg is not a Noir package" >&2; exit 1; }
  pkg=$(grep -m1 '^name' "$d/Nargo.toml" | sed 's/.*= *"\(.*\)"/\1/')
  (cd "$d" && nargo compile --silence-warnings > "$d/target-compile.log" 2>&1) \
    || { tail -30 "$d/target-compile.log" >&2; echo "$arg: nargo compile failed" >&2; exit 1; }
  rm -f "$d/target-compile.log"
  json="$d/target/$pkg.json"
  [ -s "$json" ] || { echo "$arg: no $json after compile" >&2; exit 1; }
  gates=$(bb gates -b "$json" 2>/dev/null)
  size=$(printf '%s' "$gates" | python3 -c 'import json,sys; d=json.load(sys.stdin)["functions"][0]; print(d["circuit_size"], d["acir_opcodes"])')
  bb write_vk -b "$json" -o "$VK" -t evm > /dev/null 2>&1 \
    || { echo "$arg: bb write_vk failed" >&2; exit 1; }
  k=$(head -c 32 "$VK/vk" | xxd -p | tr -d '\n' | python3 -c 'import sys; print(int(sys.stdin.read(), 16))')
  read -r cs ops <<< "$size"
  echo "$arg: circuit_size $cs, acir_opcodes $ops, dyadic 2^$k"
done
