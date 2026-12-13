#!/bin/sh
# Run after scripts/check.sh. Runtime checks remain offline, including HTTP fixture.
set -eu
cd "$(dirname "$0")/.."
metadata=$(mktemp)
trap 'rm -f "$metadata"' EXIT
# Build the standalone worker and the explicitly selected test harness first.
docker run --rm --network none -v "$PWD:/app" -v lps-cargo:/usr/local/cargo/registry -v lps-target:/app/target \
  lps-dev cargo build --bin lps-tool --locked --offline
docker run --rm --network none -v "$PWD:/app" -v lps-cargo:/usr/local/cargo/registry -v lps-target:/app/target \
  lps-dev cargo test -p lpsd --lib --no-run --locked --offline --message-format=json > "$metadata"
# Pick the lpsd test harness from cargo's JSON messages without extra tools.
test_binary=$(grep '"test":true' "$metadata" | grep -o '"executable":"[^"]*"' | head -n 1 | cut -d'"' -f4)
[ -n "$test_binary" ] || { echo "could not find the lpsd test binary" >&2; exit 1; }
case "$test_binary" in
  /app/target/*) ;;
  *) echo "the lpsd test binary is outside the target volume: $test_binary" >&2; exit 1 ;;
esac
# The sandbox runner looks for lps-tool beside the running binary. Newer Cargo
# versions keep test binaries outside target/debug/deps, so copy it beside the test.
docker run --rm --network none -v lps-target:/app/target lps-dev \
  cp /app/target/debug/lps-tool "$(dirname "$test_binary")/lps-tool"
set --
if [ -n "${LPS_APPARMOR_PROFILE:-}" ]; then
  set -- --security-opt "apparmor=$LPS_APPARMOR_PROFILE"
fi
docker run --rm --network none "$@" --cap-drop ALL \
  --cap-add SYS_ADMIN --cap-add SETUID --cap-add SETGID --cap-add SETPCAP --cap-add CHOWN \
  --security-opt no-new-privileges:true --security-opt "seccomp=$PWD/docker/seccomp-container.json" --cgroupns private \
  -v "$PWD:/app:ro" -v lps-target:/app/target:ro \
  --entrypoint /app/docker/entrypoint.sh lps-dev \
  "$test_binary" tool_bus::tests::real_sandbox_offline --exact --ignored --nocapture
