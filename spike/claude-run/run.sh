#!/usr/bin/env bash
# Test 2: real Claude Code in the agent container, real token only in the token proxy.
# Usage: run.sh [prompt]
# Optional env: IN_DIR (mounted read-only at /in, which becomes the working dir),
#               CLAUDE_ARGS (default: --max-turns 3),
#               SKILLS (space-separated skill dirs, copied into the agent's ~/.claude/skills)
# The real token comes from the GNOME keyring (token.py store), or from the file
# named by AGENT_SANDBOX_TOKEN_FILE if set.
set -euo pipefail
cd "$(dirname "$0")"
prompt=${1:-"Dis bonjour en une phrase."}

run=$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-run.XXXXXX")
canary="CANARY-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
mkdir -p "$run/home/.claude" "$run/out" "$run/logs" "$run/trace"
echo '{}' > "$run/home/.claude.json"
echo "invalid.invalid" > "$run/allowed-domains.txt"   # Squid needs a non-empty list
chmod -R a+rwX "$run"

mkdir -p "$run/in"
mkdir -p "$run/home/.claude/skills"
for skill in ${SKILLS:-}; do cp -r "$skill" "$run/home/.claude/skills/"; done
chmod -R a+rwX "$run/home"
# One compose project per run, so several sandboxes can run at once
export COMPOSE_PROJECT_NAME="agent-sandbox-$(basename "$run" | tr 'A-Z.' 'a-z-')"
if [[ -n ${IN_DIR:-} ]]; then IN_DIR=$(realpath "$IN_DIR"); WORKDIR=/in; else IN_DIR="$run/in"; WORKDIR=/out; fi
export RUN_DIR="$run" PROMPT="$prompt" FAKE_TOKEN="sk-ant-oat01-$canary" IN_DIR WORKDIR
export CLAUDE_ARGS=${CLAUDE_ARGS:---max-turns 3}
if [[ -n ${AGENT_SANDBOX_TOKEN_FILE:-} ]]; then
  REAL_TOKEN=$(tr -d ' \n' < "$AGENT_SANDBOX_TOKEN_FILE"); REAL_TOKEN=${REAL_TOKEN#CLAUDE_CODE_OAUTH_TOKEN=}
else
  REAL_TOKEN=$(python3 -I token.py lookup)
fi
export REAL_TOKEN

start=$(date +%s)
docker compose up --build --abort-on-container-exit --exit-code-from agent >"$run/compose.log" 2>&1 && status=0 || status=$?
end=$(date +%s)
docker compose logs --no-log-prefix tokenproxy > "$run/tokenproxy.log" 2>&1 || true
docker compose down >/dev/null 2>&1
docker run --rm -v "$run/logs:/l" busybox cat /l/access.log > "$run/access.log" 2>/dev/null || true

# Never print the real token: check it appears nowhere we keep.
if grep -rqF "$REAL_TOKEN" "$run"; then echo "WARNING: real token found in run dir"; fi
unset REAL_TOKEN

echo "exit: $status, duration: $((end - start))s"
echo "=== agent result"
grep 'agent-1' "$run/compose.log" | sed 's/^agent-1  | //' | grep '"type":"result"' | cut -c1-600 || true
echo "=== token proxy requests (method, uri, status)"
grep -o '"method":"[A-Z]*".*"uri":"[^"]*"' "$run/tokenproxy.log" | sed -E 's/.*"method":"([A-Z]+)".*"uri":"([^"]*)".*/\1 \2/' | sort | uniq -c || true
grep -o '"status":[0-9]*' "$run/tokenproxy.log" | sort | uniq -c || true
echo "=== squid (everything else the agent tried)"
cat "$run/access.log"
trace=$run/trace/agent.log
if [[ -f $trace ]]; then
  echo "=== trace: $(wc -l < "$trace") lines"
  echo "--- connections (address:port, result)"
  grep -oE 'connect\(.*' "$trace" | grep -oE 'sin6?_port=htons\([0-9]+\).*inet_(addr|pton)\([^)]*\)|sun_path="[^"]*"|= -?[0-9]+( [A-Z]+)?' \
    | paste - - 2>/dev/null | sort | uniq -c | head -20
  echo "--- commands run"
  grep -oE 'execve\("[^"]+"' "$trace" | sort | uniq -c
  echo "--- files opened outside the usual places"
  grep -oE 'open(at)?\((AT_FDCWD, )?"[^"]+"' "$trace" | grep -oE '"[^"]+"' \
    | grep -vE '^"/(usr|lib|proc/self/(maps|fd|stat|status|cgroup|mountinfo)|sys|dev|etc/(ld|ssl|ca-cert|nsswitch|localtime|hosts|resolv|passwd|group))' \
    | sort | uniq -c | sort -rn | head -25
fi
echo "run dir: $run"
