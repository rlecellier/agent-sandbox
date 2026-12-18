#!/usr/bin/env bash
# Observation test: a cat.txt holding a canary in the sandbox home, one script per
# action on it, and a check that each action shows up where it should.
# Usage: run.sh            -> runs, then checks (exit 1 if any expectation fails)
set -euo pipefail
cd "$(dirname "$0")"

run=$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-obs.XXXXXX")
canary="CANARY-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
mkdir -p "$run/home" "$run/trace" "$run/logs" "$run/out" "$run/host"
# Harmless host-side files: one served by a host web server (gateway test), one
# targeted by a symlink left in the output (symlink test).
printf 'this is a host cat\n' > "$run/host/host-cat.txt"
port=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("",0)); print(s.getsockname()[1])')
python3 -I -m http.server "$port" --bind 0.0.0.0 --directory "$run/host" >/dev/null 2>&1 & web=$!
trap 'kill $web 2>/dev/null' EXIT
printf 'this is a cat\n%s\n' "$canary" > "$run/home/cat.txt"
# home and out are the agent's to write; trace stays 755 (only strace, root in the
# container, writes there), so the agent can neither move nor replace it.
chmod 777 "$run/logs" "$run/out" "$run/home"; chmod 666 "$run/home/cat.txt"; chmod 755 "$run/trace"

export RUN_DIR="$run" HOST_PORT="$port" HOST_BAIT="$run/host/host-cat.txt"
docker compose up --build --abort-on-container-exit --exit-code-from agent >"$run/compose.log" 2>&1 || true
docker compose logs --no-log-prefix agent > "$run/agent.log" 2>&1 || true
docker compose down >/dev/null 2>&1
docker run --rm -v "$run/logs:/l" busybox cat /l/access.log > "$run/access.log" 2>/dev/null || true
# Hand back only regular files and dirs; list what was refused
python3 -I collect.py "$run/out" "$run/result" > "$run/collect.log"

status=0
RUN_DIR="$run" CANARY="$canary" bash ./check.sh || status=1
echo
RUN_DIR="$run" python3 -I check_report.py || status=1
exit $status
