#!/usr/bin/env bash
# Run the complete lab: (re)generate PKI, then execute both rotation drills.
set -euo pipefail
cd "$(dirname "$0")/.."
./bin/labctl run-all
