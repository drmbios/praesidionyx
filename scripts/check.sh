#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker build --network "${LPS_BUILD_NETWORK:-default}" --target development -t lps-dev -f docker/Dockerfile .
docker run --rm -v "$PWD:/app" -v lps-cargo:/usr/local/cargo/registry -v lps-target:/app/target lps-dev cargo fetch --locked
# Toolchain/protoc/dependencies are now present. These checks have no network.
docker run --rm --network none -e ANTHROPIC_API_KEY= -e LPS_PROVIDER=mock \
  -v "$PWD:/app" -v lps-cargo:/usr/local/cargo/registry -v lps-target:/app/target \
  lps-dev sh -c 'cargo test --workspace --locked --offline && cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked --offline -- -D warnings'
