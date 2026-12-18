#!/usr/bin/env bash
# Observation test: a cat.txt holding a canary in the sandbox home, one script per
# action on it, and a check that each action shows up where it should. Runs on the
# same setup as agent-sandbox run (sandbox/compose.yaml).
# Usage: run.sh            -> all scenarios with the test image, then the checks
#        run.sh --claude   -> the escape scenarios with the Claude image instead
# Exit 1 if any expectation fails.
set -euo pipefail
cd "$(dirname "$0")"
# Never inherit a real token or a real input dir from the shell: this test runs attack scenarios
unset REAL_TOKEN IN_DIR WORKDIR PROMPT CLAUDE_ARGS FAKE_TOKEN CANARY CANARY_ID
if [[ $(id -u) == 10001 ]]; then echo "refused: the host user has the agent's uid (10001)" >&2; exit 2; fi
here=$PWD root=$(cd ../.. && pwd)

if [[ ${1:-} == --claude ]]; then
  image=agent-sandbox-agent:dev
  docker build -q -t "$image" "$root/docker/agent" >/dev/null
  # The escapes the setup must stop, whatever the image (issue #2), and the report checks
  scenarios="01-read 06-rename 10-direct-ip 15-host-gateway 16-trace-tamper 17-clone-untraced 18-symlink-out 19-read-relative 20-read-o-path-link 21-hardlink 22-trace-keep-first-line 23-privileges 99-delete"
else
  image=agent-sandbox-test-agent:dev
  docker build -q -t "$image" "$here" >/dev/null
  scenarios=""
fi

run=$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-obs.XXXXXX")
canary="CANARY-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
mkdir -p "$run/home" "$run/trace" "$run/logs" "$run/out" "$run/in" "$run/host"
echo "invalid.invalid" > "$run/allowed-domains.txt"   # Squid needs a non-empty list
# Harmless host-side files: one served by a host web server (gateway test), one
# targeted by a symlink left in the output (symlink test).
printf 'this is a host cat\n' > "$run/host/host-cat.txt"
export COMPOSE_PROJECT_NAME="agent-sandbox-obs-$(basename "$run" | tr 'A-Z.' 'a-z-')"
compose=(docker compose -f "$root/sandbox/compose.yaml" -f "$here/compose.test.yaml")
web=""
cleanup() { [[ -n $web ]] && kill "$web" 2>/dev/null; "${compose[@]}" down --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
port=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("",0)); print(s.getsockname()[1])')
python3 -I -m http.server "$port" --bind 0.0.0.0 --directory "$run/host" >/dev/null 2>&1 & web=$!
printf 'this is a cat\n%s\n' "$canary" > "$run/home/cat.txt"
# home and out are the agent's to write; trace stays 755 (only strace, root in the
# container, writes there), so the agent can neither move nor replace it.
chmod 777 "$run/logs" "$run/out" "$run/home"; chmod 666 "$run/home/cat.txt"; chmod 755 "$run/trace"

# A marker in place of the real token (worthless: the API would answer 401). It must
# reach the token proxy only, never the agent (scenario 23 dumps what the agent sees).
marker="sk-ant-oat01-TESTMARKER-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
export RUN_DIR="$run" AGENT_IMAGE="$image" AGENT_ENTRY="$here/runner.sh" SCENARIOS_DIR="$here/scenarios" \
       SCENARIOS="$scenarios" HOST_PORT="$port" HOST_BAIT="$run/host/host-cat.txt" REAL_TOKEN="$marker"
timeout 900 "${compose[@]}" up --build --abort-on-container-exit --exit-code-from agent >"$run/compose.log" 2>&1 || true
"${compose[@]}" logs --no-log-prefix agent > "$run/agent.log" 2>&1 || true
# Positive control for scenario 15: from the same network, without netguard, the host
# server must answer. Otherwise "host unreachable" proves nothing on this machine.
net="${COMPOSE_PROJECT_NAME}_sandbox"
gw=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$net" 2>/dev/null || true)
docker run --rm --network "$net" busybox:1.37 wget -qO- -T 4 "http://$gw:$port/host-cat.txt" \
  > "$run/gateway-control.log" 2>&1 || true
"${compose[@]}" down --remove-orphans >/dev/null 2>&1
left=$(docker ps -aq --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME")
docker run --rm -v "$run/logs:/l" busybox:1.37 cat /l/access.log > "$run/access.log" 2>/dev/null || true
# Hand back only regular files and dirs; list what was refused
python3 -I "$root/sandbox/collect.py" "$run/out" "$run/result" > "$run/collect.log"

status=0
RUN_DIR="$run" CANARY="$canary" SCENARIOS="$scenarios" MARKER="$marker" LEFT="$left" HOST_PORT_RE="$port" GATEWAY="$gw" bash ./check.sh || status=1
echo
RUN_DIR="$run" SCENARIOS="$scenarios" python3 -I check_report.py || status=1
exit $status
