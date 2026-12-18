#!/usr/bin/env bash
# Test 5: which header carries the token, with a fake token and a fake API that logs requests.
# Runs claude with an empty environment and a throwaway HOME, so no real credential is used.
set -euo pipefail
cd "$(dirname "$0")"
home=$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-home.XXXXXX")
python3 -I fake_api.py > requests.jsonl 2>&1 & srv=$!; trap 'kill $srv' EXIT; sleep 1
timeout 40 env -i PATH=/usr/bin:/bin HOME="$home" ANTHROPIC_BASE_URL=http://127.0.0.1:18999 \
  CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-CANARY-fake CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
  "$(command -v claude)" -p "dis bonjour" --max-turns 1 < /dev/null || true
cat requests.jsonl
