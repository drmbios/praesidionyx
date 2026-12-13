#!/bin/sh
# Build, boot and demonstrate the offline mock setup, then report the elapsed time.
# Only Docker with Compose is needed on the host.
set -eu
cd "$(dirname "$0")/.."
started=$(date +%s)
# This demonstration is explicitly offline: override any local provider choice.
LPS_PROVIDER=mock ANTHROPIC_API_KEY='' docker compose up --build -d --wait
LPS_PROVIDER=mock ANTHROPIC_API_KEY='' sh scripts/demo.sh
elapsed=$(( $(date +%s) - started ))
if [ "$elapsed" -lt 300 ]; then under=yes; else under=no; fi
echo "Quickstart completed in ${elapsed}s (under 5 minutes: $under)."
