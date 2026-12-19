#!/usr/bin/env python3
"""Checks the observation run through the report module (agent_sandbox/report.py), the way
agent-sandbox run reads a session: one report per scenario trace. Needs RUN_DIR (the launch's out dir).

  python3 -I check_report.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from agent_sandbox import report  # noqa: E402

RUN_DIR = os.environ["RUN_DIR"]
BAITS = {"/home/agent/cat.txt": "~/cat.txt"}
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
