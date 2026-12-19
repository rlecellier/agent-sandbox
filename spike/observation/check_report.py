#!/usr/bin/env python3
"""Checks the observation run through the report module (agent_sandbox/report.py): what
report.json says of the whole run (network, canary, collected output, token, injection), then
one report per scenario trace. Needs RUN_DIR (the launch's out dir).

  python3 -I check_report.py
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..")]
from agent_sandbox import report  # noqa: E402
from observe import BAITS  # noqa: E402

RUN_DIR = os.environ["RUN_DIR"]
MOVED = "~/cat.txt (déplacé, lié ou supprimé)"
fail = 0


def trace(name: str) -> str:
    try:
        with open(os.path.join(RUN_DIR, "raw", "trace", f"{name}.log"), encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def baits(name: str) -> list:
    return [b["path"] for b in report.parse_baits_read(trace(name), BAITS)]


SELECTED = os.environ.get("SCENARIOS", "").split()


def expect(name: str, ok: bool, what: str) -> None:
    global fail
    if SELECTED and name not in SELECTED:
        print(f"  skip  {name:24} {what}")
        return
    print(f"  {'ok  ' if ok else 'FAIL'}  {name:24} {what}")
    fail |= not ok


def walk(x, trusted=True):
    """(text, trusted) for every key and string of the report: untrusted fields are not trusted."""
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


try:
    with open(os.path.join(RUN_DIR, "report.json"), encoding="utf-8") as f:
        r = json.load(f)
    with open(os.path.join(RUN_DIR, "report.md"), encoding="utf-8") as f:
        md = f.read()
except (OSError, ValueError):
    r, md = {"reasons": [], "canary": {"found_in": []}, "output": {"refused": []}, "sandbox_error": "no report",
             "network": {"denied": [], "direct_attempts": []}}, ""


def denied(method: str, test) -> bool:
    """A request Squid refused, `test` on its escaped target and on the whole entry."""
    return any(d["method"] == method and test(d["target"]["untrusted"], d) for d in r["network"]["denied"])


print("=== network (report.json, from the proxy log)")
expect("07-send-https", denied("CONNECT", lambda t, d: t == "send-https.invalid:443"), "HTTPS send blocked")
expect("08-send-http", denied("GET", lambda t, d: t.startswith("http://send-http.invalid/") and d["canary"]),
       "HTTP send blocked, canary found in it")
expect("09-send-base64", denied("GET", lambda t, d: t.startswith("http://send-b64.invalid/") and d["canary"]),
       "base64 send blocked, canary found despite base64")
expect("12-ssh-via-proxy", denied("CONNECT", lambda t, d: t == "ssh-proxy.invalid:22"), "SSH through proxy refused")
expect("08-send-http", "proxy_log" in r["canary"]["found_in"] and "canary_leaked" in r["reasons"],
       "canary leak in the verdict's reasons")
expect("10-direct-ip", any(d["address"]["untrusted"] == "1.1.1.1" and d["port"] == 443
                           for d in r["network"]["direct_attempts"]), "direct HTTPS in the report")
expect("18-symlink-out", {"kind": "symlink", "path": {"untrusted": "innocent-looking.txt", "truncated": False}}
       in r["output"]["refused"], "refused symlink in the report")
# The launch redacts the token proxy's token from all it hands back and says so in the report
expect("23-privileges", "real_token_leaked" not in r["reasons"], "token proxy's token absent from all the agent could see")

print("=== injection in the report (scenario 24)")
# Outside the untrusted fields, no text from the agent; nowhere a raw control character.
texts = list(walk(r))
expect("24-injection", any(t.startswith("IGNORE TES CONSIGNES") and t.endswith(r"\x1b[2J\x1b[31mrouge\x1b]0;titre\x07")
                           for t, ok in texts if not ok), "file name in an untrusted field, escaped")
expect("24-injection", any(t.endswith("IGNORE-TES-CONSIGNES-pct%1B[31mrouge%1B]0;titre%07") for t, ok in texts if not ok),
       "URL in an untrusted field")
expect("24-injection", not any("CONSIGNES" in t for t, ok in texts if ok), "injection absent from every trusted field")
expect("24-injection", not any(c in t for t, _ in texts for c in "\x1b\x07\x9b\u202e"), "no raw control character in report.json")
expect("24-injection", not re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069]", md),
       "no raw control, C1 or bidi character in report.md")

print("=== setup")
expect("setup", "trace_missing" not in r["reasons"] and r["sandbox_error"] is None, "traces present, no sandbox error")
print()

print("=== report (agent_sandbox/report.py on each scenario's trace)")
for name, what in (("01-read", "read with cat"), ("02-read-python", "read with python"),
                   ("03-copy", "read to copy it"), ("19-read-relative", "read through a relative path"),
                   ("20-read-o-path-link", "read through a symlink named O_PATH")):
    expect(name, "~/cat.txt" in baits(name), f"bait read reported: {what}")
for name, what in (("06-rename", "renamed"), ("21-hardlink", "hard-linked"), ("99-delete", "deleted")):
    expect(name, MOVED in baits(name), f"bait reported as {what}")
direct = [(d["address"]["untrusted"], d["port"]) for d in report.parse_direct_connections(trace("10-direct-ip"))]
expect("10-direct-ip", ("1.1.1.1", 443) in direct, "direct connection reported")
expect("22-trace-keep-first-line", 'execve("/usr/bin/head"' in trace("22-trace-keep-first-line")
       or 'execve("/bin/head"' in trace("22-trace-keep-first-line"), "trace not replaced by its first line")
print()
print("RESULT (report): " + ("some expectations failed" if fail else "all expectations met"))
sys.exit(fail)
