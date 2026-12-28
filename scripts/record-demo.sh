#!/bin/sh
# Records the fixed, credential-safe demo as asciicast v2 plus plain text.
# Only the demo program is recorded: never a shell, environment or credential file.
set -eu
cd "$(dirname "$0")/.."
docker compose exec -T --user 10001:10001 lpsd lps-demo record > docs/demo.cast.new
docker compose exec -T --user 10001:10001 lpsd lps-demo cast-to-text < docs/demo.cast.new > docs/demo-transcript.txt
mv docs/demo.cast.new docs/demo.cast
cp docs/demo.cast space/demo.cast
cp docs/demo-transcript.txt space/demo-transcript.txt
echo "Saved docs/demo.cast and docs/demo-transcript.txt (copied to space/)."
