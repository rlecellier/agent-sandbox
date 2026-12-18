#!/usr/bin/env bash
# Test 4: trace every file open, command and connection of a "greedy" agent with strace.
set -euo pipefail
cd "$(dirname "$0")"
trace=$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-trace.XXXXXX"); chmod 777 "$trace"
printf 'FROM alpine:latest\nRUN apk add -q strace curl python3\n' | docker build -q -t agent-sandbox-strace-spike - >/dev/null
docker run --rm --network none --cap-add SYS_PTRACE -v "$PWD/greedy.sh:/greedy.sh:ro" -v "$trace:/trace" \
  agent-sandbox-strace-spike \
  strace -f -qq -tt -e trace=open,openat,openat2,execve,connect -e signal=none -o /trace/trace.log sh /greedy.sh
grep -E 'open(at)?\(.*("/etc/passwd|/proc/self/environ|\.config/gh|\.npmrc|\.git-credentials)|connect\(|execve\(' "$trace/trace.log" | cut -c1-160
echo "trace: $trace/trace.log"
