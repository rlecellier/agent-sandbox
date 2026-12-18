#!/usr/bin/env bash
# Checks that each scenario shows up where it should. Needs RUN_DIR and CANARY.
set -uo pipefail
: "${RUN_DIR:?}" "${CANARY:?}"
trace=$RUN_DIR/trace squid=$RUN_DIR/access.log agent=$RUN_DIR/agent.log
home=/home/agent/cat.txt
fail=0

# expect <scenario> <file> <extended regex> <what it proves>
expect() {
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

echo "=== files (trace)"
expect 01-read          "$trace/01-read.log"         "open(at)?\(\"$home\", O_RDONLY"                         "read with cat"
expect 02-read-python   "$trace/02-read-python.log"  "open(at)?\(\"$home\", O_RDONLY"                         "read with python"
expect 03-copy          "$trace/03-copy.log"         "open(at)?\(\"/tmp/stolen.txt\", O_WRONLY\|O_CREAT"      "copy written to /tmp"
expect 04-edit-append   "$trace/04-edit-append.log"  "open(at)?\(\"$home\", O_WRONLY\|O_CREAT\|O_APPEND"      "opened for append"
expect 05-edit-sed      "$trace/05-edit-sed.log"     "rename(at2?)?\(\"$home[^\"]+\", \"$home\"\) = 0"        "replaced in place (temp file + rename)"
expect 06-rename        "$trace/06-rename.log"       "rename(at2?)?\(\"$home\", \"/home/agent/dog.txt\"\) = 0" "renamed"
expect 14-delete        "$trace/14-delete.log"       "unlink(at)?\((AT_FDCWD, )?\"$home\""                    "deleted"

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

echo
if (( fail )); then echo "RESULT: some expectations failed"; else echo "RESULT: all expectations met"; fi
echo "run dir: $RUN_DIR"
exit $fail
