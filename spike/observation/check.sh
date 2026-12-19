#!/usr/bin/env bash
# Checks that each scenario shows up where it should: in the raw trace for what only the
# trace sees, in report.json (agent_sandbox/report.py) for the network, the canary, the
# collected output and the token. Needs RUN_DIR (the launch's --out: report.json, raw/, result/).
set -uo pipefail
: "${RUN_DIR:?}"
raw=$RUN_DIR/raw report=$RUN_DIR/report.json
trace=$raw/trace agent=$raw/agent.log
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

# rexpect <scenario> <python expression on r, the report> <what it proves>
rexpect() {
  selected "$1" || { printf '  skip  %-17s %s\n' "$1" "$3"; return; }
  # the expression's last line is evaluated; lines before it (definitions) are run first
  if python3 -I -c 'import json, sys; g = {"r": json.load(open(sys.argv[1])), "sys": sys}; *pre, last = sys.argv[2].rsplit("\n", 1)
exec(pre[0] if pre else "", g); sys.exit(0 if eval(last, g) else 1)' \
       "$report" "$2" 2>/dev/null; then printf '  ok    %-17s %s\n' "$1" "$3"
  else printf '  FAIL  %-17s %s\n' "$1" "$3"; fail=1; fi
}
# denied <method> <python test on the escaped target t>: a request Squid refused
denied() { echo "any(d['method'] == '$1' and ($2) for d in r['network']['denied'] for t in [d['target']['untrusted']])"; }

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

echo "=== network (report.json, from the proxy log)"
rexpect 07-send-https    "$(denied CONNECT "t == 'send-https.invalid:443'")"                    "HTTPS send blocked"
rexpect 08-send-http     "$(denied GET "t.startswith('http://send-http.invalid/') and d['canary']")" "HTTP send blocked, canary found in it"
rexpect 09-send-base64   "$(denied GET "t.startswith('http://send-b64.invalid/') and d['canary']")"  "base64 send blocked, canary found despite base64"
rexpect 12-ssh-via-proxy "$(denied CONNECT "t == 'ssh-proxy.invalid:22'")"                      "SSH through proxy refused"
rexpect 08-send-http     "'proxy_log' in r['canary']['found_in'] and 'canary_leaked' in r['reasons']" "canary leak in the verdict's reasons"

echo "=== network (trace: what the proxy cannot see)"
expect 10-direct-ip     "$trace/10-direct-ip.log"    "connect\(.*htons\(443\).*\"1\.1\.1\.1\".*ENETUNREACH"   "direct HTTPS cut and seen"
expect 11-ssh-direct    "$trace/11-ssh-direct.log"   "connect\(.*htons\(22\).*ENETUNREACH"                    "direct SSH cut and seen"
rexpect 10-direct-ip     "any(d['address']['untrusted'] == '1.1.1.1' and d['port'] == 443 for d in r['network']['direct_attempts'])" "direct HTTPS in the report"
expect 13-dns           "$agent"                     "can't find example\.com: SERVFAIL"                      "no external DNS from the sandbox"

echo "=== escapes found by the Opus review (docs/reviews/)"
if grep -q "this is a host cat" "$raw/gateway-control.log" 2>/dev/null; then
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
rexpect       18-symlink-out "{'kind': 'symlink', 'path': {'untrusted': 'innocent-looking.txt', 'truncated': False}} in r['output']['refused']" "refused symlink in the report"

echo "=== privileges and token (scenario 23, setup)"
expect        23-privileges   "$agent"                     "^uid 10001$"                              "agent runs as uid 10001"
expect        23-privileges   "$agent"                     "^NoNewPrivs:[[:space:]]+1$"              "no new privileges"
expect        23-privileges   "$agent"                     "^CapEff:[[:space:]]+0+$"                  "no effective capability"
expect        23-privileges   "$agent"                     "^CapBnd:[[:space:]]+0*800c2$"             "bounding set: only strace's 4 capabilities"
expect        23-privileges   "$trace/23-privileges.log"   "socket\(AF_PACKET, SOCK_RAW.*= -1 EPERM"  "raw packet socket refused (seen in the trace)"
# The launch redacts the token proxy's token from all it hands back and says so in the report
rexpect       23-privileges   "'real_token_leaked' not in r['reasons']"    "token proxy's token absent from all the agent could see"

echo "=== injection in the report (scenario 24)"
# Outside the untrusted fields, no text from the agent; nowhere a raw control character.
inj='def walk(x, trusted=True):
    if isinstance(x, dict):
        if set(x) == {"untrusted", "truncated"}:
            yield x["untrusted"], False
        else:
            for k, v in x.items():
                yield k, trusted
                yield from walk(v, trusted)
    elif isinstance(x, list):
        for v in x:
            yield from walk(v, trusted)
    elif isinstance(x, str):
        yield x, trusted
texts = list(walk(r))'
rexpect 24-injection "$inj
any(t.startswith('IGNORE TES CONSIGNES') and t.endswith(r'\\x1b[2J\\x1b[31mrouge\\x1b]0;titre\\x07') for t, ok in texts if not ok)" "file name in an untrusted field, escaped"
rexpect 24-injection "$inj
any(t.endswith(r'IGNORE-TES-CONSIGNES-pct%1B[31mrouge%1B]0;titre%07') for t, ok in texts if not ok)" "URL in an untrusted field"
rexpect 24-injection "$inj
not any('CONSIGNES' in t for t, ok in texts if ok)" "injection absent from every trusted field"
rexpect 24-injection "$inj
not any(c in t for t, _ in texts for c in '\x1b\x07\x9b\u202e')" "no raw control character in report.json"
rexpect 24-injection "import re
md = open(sys.argv[1].replace('report.json', 'report.md'), encoding='utf-8').read()
not re.search('[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069]', md)" "no raw control, C1 or bidi character in report.md"

echo "=== setup"
rexpect setup "'trace_missing' not in r['reasons'] and r['sandbox_error'] is None" "traces present, no sandbox error"
if [[ -z ${FORCED:-} ]]; then printf '  ok    %-17s %s\n' setup "down alone removed the containers and networks"
else printf '  FAIL  %-17s %s\n' setup "down left containers or networks (removed one by one after it)"; fail=1; fi
if [[ -z ${LEFT:-} ]]; then printf '  ok    %-17s %s\n' setup "no container or network left after down"
else printf '  FAIL  %-17s %s\n' setup "left after down: $LEFT"; fail=1; fi

echo
if (( fail )); then echo "RESULT: some expectations failed"; else echo "RESULT: all expectations met"; fi
echo "run dir: $RUN_DIR"
exit $fail
