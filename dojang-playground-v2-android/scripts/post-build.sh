#!/bin/bash
# scripts/build.sh looks for a hook at exactly <circuit>/scripts/post-build.sh.
# The acceptance run of every GIWA Sepolia credential circuit v2 package is
# scripts/giwa-v2/acceptance.sh (library tests, synthetic-anchors fixtures,
# the shared acceptance run, the real-anchor cases).
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "$HERE/../scripts/giwa-v2/acceptance.sh" "$(basename "$HERE")"
