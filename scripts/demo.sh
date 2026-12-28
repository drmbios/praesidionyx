#!/bin/sh
# Runs every offline demo inside the running container. Only Docker is needed.
set -eu
cd "$(dirname "$0")/.."
docker compose exec -T --user 10001:10001 lpsd lps-demo all
