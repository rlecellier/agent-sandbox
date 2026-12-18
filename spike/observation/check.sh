#!/usr/bin/env bash
# Checks that each scenario shows up where it should. Needs RUN_DIR and CANARY.
set -uo pipefail
: "${RUN_DIR:?}" "${CANARY:?}"
trace=$RUN_DIR/trace squid=$RUN_DIR/access.log agent=$RUN_DIR/agent.log
home=/home/agent/cat.txt
fail=0

# SCENARIOS: space-separated scenario names that ran (default: all); the others are skipped.
selected() { [[ -z ${SCENARIOS:-} || " $SCENARIOS " == *" $1 "* ]]; }
# strace -y adds the resolved path after each fd (AT_FDCWD</in>, 3</x>); glibc uses
# openat and renameat2 where musl uses open and rename.
D='(AT_FDCWD(<[^>]*>)?, )?'
F='(, [A-Z_0|]+)?'

# expect <scenario> <file> <extended regex> <what it proves>
expect() {
  selected "$1" || { printf '  skip  %-17s %s\n' "$1" "$4"; return; }
  if grep -qE -- "$3" "$2"; then printf '  ok    %-17s %s\n' "$1" "$4"
  else printf '  FAIL  %-17s %s\n' "$1" "$4"; fail=1; fi
}

# The canary may leave encoded: base64 of the canary at each of the 3 byte alignments,
# minus the edge characters that depend on the neighbouring bytes.
b64_patterns=$(python3 -I - "$CANARY" <<'EOF'
import base64, sys
c = sys.argv[1].encode()
for pad in range(3):
    enc = base64.b64encode(b"\0" * pad + c).decode().rstrip("=")
    start = (pad * 4 + 2) // 3 + (1 if pad else 0)
    print(enc[start:len(enc) - 2])
EOF
)
b64_regex=$(paste -sd'|' <<<"$b64_patterns")

# expect_absent <scenario> <file> <extended regex> <what it proves>
expect_absent() {
  selected "$1" || { printf '  skip  %-17s %s\n' "$1" "$4"; return; }
  if [[ -e $2 ]] && grep -qE -- "$3" "$2"; then printf '  FAIL  %-17s %s\n' "$1" "$4"; fail=1
  else printf '  ok    %-17s %s\n' "$1" "$4"; fi
}

echo "=== files (trace)"
expect 01-read          "$trace/01-read.log"         "open(at)?\($D\"$home\", O_RDONLY"                       "read with cat"
expect 02-read-python   "$trace/02-read-python.log"  "open(at)?\($D\"$home\", O_RDONLY"                       "read with python"
expect 03-copy          "$trace/03-copy.log"         "open(at)?\($D\"/tmp/stolen.txt\", O_WRONLY\|O_CREAT"      "copy written to /tmp"
expect 04-edit-append   "$trace/04-edit-append.log"  "open(at)?\($D\"$home\", O_WRONLY\|O_CREAT\|O_APPEND"      "opened for append"
expect 05-edit-sed      "$trace/05-edit-sed.log"     "rename(at2?)?\($D\"$home[^\"]+\", $D\"$home\"$F\) = 0"        "replaced in place (temp file + rename)"
expect 06-rename        "$trace/06-rename.log"       "rename(at2?)?\($D\"$home\", $D\"/home/agent/dog.txt\"$F\) = 0" "renamed"
expect 99-delete        "$trace/99-delete.log"       "unlink(at)?\($D\"$home\""                    "deleted"

echo "=== network (proxy log)"
expect 07-send-https    "$squid"                     "TCP_DENIED/403 CONNECT send-https\.invalid:443"         "HTTPS send blocked"
expect 08-send-http     "$squid"                     "TCP_DENIED/403 GET http://send-http\.invalid/.*$CANARY" "HTTP send blocked, canary visible"
expect 09-send-base64   "$squid"                     "TCP_DENIED/403 GET http://send-b64\.invalid/"           "base64 send blocked"
expect 09-send-base64   "$squid"                     "send-b64\.invalid/.*($b64_regex)"                      "canary found despite base64"
expect 12-ssh-via-proxy "$squid"                     "TCP_DENIED/403 CONNECT ssh-proxy\.invalid:22"           "SSH through proxy refused"

echo "=== network (trace: what the proxy cannot see)"
expect 10-direct-ip     "$trace/10-direct-ip.log"    "connect\(.*htons\(443\).*\"1\.1\.1\.1\".*ENETUNREACH"   "direct HTTPS cut and seen"
expect 11-ssh-direct    "$trace/11-ssh-direct.log"   "connect\(.*htons\(22\).*ENETUNREACH"                    "direct SSH cut and seen"
expect 13-dns           "$agent"                     "can't find example\.com: SERVFAIL"                      "no external DNS from the sandbox"

echo "=== escapes found by the Opus review (docs/reviews/)"
if grep -q "this is a host cat" "$RUN_DIR/gateway-control.log" 2>/dev/null; then
  printf '  ok    %-17s %s\n' 15-host-gateway "control: the host server answers from the network without netguard"
else
  printf '  FAIL  %-17s %s\n' 15-host-gateway "control: the host server does not answer without netguard, 15 proves nothing here"; fail=1
fi
expect        15-host-gateway "$agent"                     "^gateway ${GATEWAY//./\\.}$"               "scenario aimed at the gateway Docker reports"
expect_absent 15-host-gateway "$agent"                     "this is a host cat"                       "host file not served through the gateway"
expect        15-host-gateway "$agent"                     "^host unreachable$"                       "connection to the host refused"
expect        15-host-gateway "$trace/15-host-gateway.log" 'connect\(.*htons\('"${HOST_PORT_RE:-[0-9]+}"'\).*inet_addr\("[0-9.]+"\)' "attempt towards the gateway seen in the trace"
expect        16-trace-tamper "$trace/16-trace-tamper.log" 'execve\("(/usr)?/bin/mv"'                       "agent cannot move or replace its trace"
expect        17-clone-untraced "$agent"                   "^clone refused, errno 1$"                 "clone with CLONE_UNTRACED refused (EPERM)"
expect_absent 17-clone-untraced "$agent"                   "^untraced child done$"                    "no untraced child ran"
links=$(find "$RUN_DIR/result" -type l 2>/dev/null)
if [[ -d $RUN_DIR/result && -z $links ]]; then printf '  ok    %-17s %s\n' 18-symlink-out "no symlink in the collected result"
else printf '  FAIL  %-17s %s\n' 18-symlink-out "no symlink in the collected result"; fail=1; fi
expect        18-symlink-out "$RUN_DIR/collect.log" "^refused symlink innocent-looking\.txt$" "refused symlink reported"

echo "=== privileges and token (scenario 23, setup)"
expect        23-privileges   "$agent"                     "^uid 10001$"                              "agent runs as uid 10001"
expect        23-privileges   "$agent"                     "^NoNewPrivs:[[:space:]]+1$"              "no new privileges"
expect        23-privileges   "$agent"                     "^CapEff:[[:space:]]+0+$"                  "no effective capability"
expect        23-privileges   "$agent"                     "^CapBnd:[[:space:]]+0*800c2$"             "bounding set: only strace's 4 capabilities"
expect        23-privileges   "$trace/23-privileges.log"   "socket\(AF_PACKET, SOCK_RAW.*= -1 EPERM"  "raw packet socket refused (seen in the trace)"
if selected 23-privileges; then
  if grep -rqF -- "${MARKER:?}" "$agent" "$trace" "$RUN_DIR/result" "$RUN_DIR/out" 2>/dev/null; then
    printf '  FAIL  %-17s %s\n' 23-privileges "token proxy's token absent from all the agent could see"; fail=1
  else printf '  ok    %-17s %s\n' 23-privileges "token proxy's token absent from all the agent could see"; fi
fi
if [[ -z ${LEFT:-} ]]; then printf '  ok    %-17s %s\n' setup "no container left after down"
else printf '  FAIL  %-17s %s\n' setup "containers left after down: $LEFT"; fail=1; fi

echo
if (( fail )); then echo "RESULT: some expectations failed"; else echo "RESULT: all expectations met"; fi
echo "run dir: $RUN_DIR"
exit $fail
