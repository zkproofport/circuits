#!/bin/bash
# scripts/build.sh looks for a hook at exactly <circuit>/scripts/post-build.sh.
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "$HERE/../scripts/binance/acceptance.sh" binance-attestation-android-factory
