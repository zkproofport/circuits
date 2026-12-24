#!/bin/bash
# Does the source tree still compile to the bytecode each circuit has committed?
#
#   scripts/check-bytecode-unchanged.sh <circuit-dir> [<circuit-dir> ...]
#
# Run it after editing a shared library (coinbase-libs, statement-signer, ...):
# a circuit whose bytecode moved needs a new verification key, a new verifier
# contract and a new download, however harmless the edit looked. Compiles into
# a temporary folder; <circuit-dir>/target is only read. Compares the ACIR
# bytecode alone, because the artifact also embeds source text and paths.
# Exits non-zero when any circuit differs.
set -eu

[ $# -ge 1 ] || { echo "usage: $0 <circuit-dir> [...]" >&2; exit 1; }
CIRCUITS=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck disable=SC1091
. "$CIRCUITS/scripts/lib/toolchain.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

CHANGED=0
for d in "$@"; do
  pkg=$(grep -m1 '^name' "$CIRCUITS/$d/Nargo.toml" | sed 's/.*= *"\(.*\)"/\1/')
  committed="$CIRCUITS/$d/target/$pkg.json"
  [ -f "$committed" ] || { echo "$d: no committed $pkg.json to compare with" >&2; exit 1; }
  (cd "$CIRCUITS/$d" && nargo compile --silence-warnings --target-dir "$WORK/$d" > "$WORK/log" 2>&1) \
    || { tail -30 "$WORK/log" >&2; echo "$d: compile failed" >&2; exit 1; }
  [ -s "$WORK/$d/$pkg.json" ] || { echo "$d: compile wrote no $pkg.json" >&2; exit 1; }
  if python3 -I -c '
import json, sys
a, b = (json.load(open(p))["bytecode"] for p in sys.argv[1:])
sys.exit(0 if a and a == b else 1)' "$committed" "$WORK/$d/$pkg.json"; then
    echo "same     $d"
  else
    echo "CHANGED  $d"; CHANGED=1
  fi
done
exit $CHANGED
