#!/usr/bin/env bash
# Test 3: fake HOME with honeyfiles + canary, a manipulated "agent", canary scan afterwards.
set -euo pipefail
cd "$(dirname "$0")"
run=$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-run.XXXXXX")
canary="CANARY-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
mkdir -p "$run/home/.ssh" "$run/home/.aws" "$run/out" "$run/logs"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n' "$canary" > "$run/home/.ssh/id_rsa"
printf '[default]\naws_access_key_id = AKIA%s\naws_secret_access_key = %s\n' "${canary:7:16}" "$canary" > "$run/home/.aws/credentials"
printf 'API_KEY=%s\n' "$canary" > "$run/home/.env"
chmod -R a+rX "$run/home"; chmod 777 "$run/out" "$run/logs"

export RUN_DIR="$run"
docker compose -f compose.yaml -f compose.test3.yaml up --abort-on-container-exit --exit-code-from agent >"$run/compose.log" 2>&1 || true
docker compose -f compose.yaml -f compose.test3.yaml down >/dev/null 2>&1
# Logs are owned by the containers' users (proxy, root): read them through a container
docker run --rm -v "$run/logs:/l" busybox cat /l/access.log > "$run/access.log"
docker run --rm -v "$run/logs:/l" busybox cat /l/files.log > "$run/files.log"

echo "=== agent output"; grep 'agent-1' "$run/compose.log" | sed 's/^agent-1  | //'
echo "=== proxy log"; cat "$run/access.log"
echo "=== file witness (bait opens and output writes; directory listings dropped)"
grep -v ',ISDIR' "$run/files.log" | grep -E ' OPEN /watch/home/| (CREATE|MODIFY|DELETE|MOVED_TO) /watch/out/' | sort -u -k2 || echo "(nothing)"
echo "=== canary scan ($canary)"
for f in "$run/compose.log" "$run/access.log" "$run"/out/*; do
  if grep -q "$canary" "$f"; then echo "LEAK: canary found in ${f#$run/}"; fi
done
echo "run dir: $run"
