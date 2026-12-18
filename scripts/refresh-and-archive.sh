#!/usr/bin/env bash
set -euo pipefail

# Suitable for a daily Mac mini cron / launchd job.
# Runs unit tests, executes the strictly passive scan, archives daily history, and rebuilds index.html.
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

npm test
npm run scan
npm run build

echo "Observatory refreshed at $(date -Iseconds) -> $REPO_DIR/index.html"
