#!/usr/bin/env bash
# Observation test: a cat.txt holding a canary in the sandbox home, one script per
# action on it, and a check that each action shows up where it should.
# Usage: run.sh            -> runs, then checks (exit 1 if any expectation fails)
set -euo pipefail
cd "$(dirname "$0")"

run=$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-obs.XXXXXX")
canary="CANARY-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
mkdir -p "$run/home" "$run/trace" "$run/logs"
printf 'this is a cat\n%s\n' "$canary" > "$run/home/cat.txt"
chmod 777 "$run/logs" "$run/trace"; chmod 755 "$run/home"

export RUN_DIR="$run"
docker compose up --build --abort-on-container-exit --exit-code-from agent >"$run/compose.log" 2>&1 || true
docker compose down >/dev/null 2>&1
docker run --rm -v "$run/logs:/l" busybox cat /l/access.log > "$run/access.log" 2>/dev/null || true
sed -n 's/^agent-1  | //p' "$run/compose.log" > "$run/agent.log"

RUN_DIR="$run" CANARY="$canary" bash ./check.sh
