#!/usr/bin/env bash
# Observation test, on the launch cycle of agent-sandbox run (see observe.py).
# Usage: run.sh            -> all scenarios with the test image, then the checks
#        run.sh --claude   -> the escape scenarios with the Claude image instead
# Exit 1 if any expectation fails.
set -euo pipefail
exec python3 -I "$(dirname "$0")/observe.py" "$@"
