#!/usr/bin/env python3
"""Build the agent's seccomp profile from Docker's default one.

Single change: `clone` is refused when it asks for CLONE_UNTRACED, which would
let a child escape strace (strace -f cannot follow it). Docker's default already
allows `clone` only when no namespace flag is set (a masked-equal-to-zero test
on the flags); CLONE_UNTRACED is added to that mask. `clone3` needs no change:
Docker's default returns ENOSYS for it without CAP_SYS_ADMIN, and libc falls back
to `clone`.

  make-profile.py <docker default.json> > agent-seccomp.json
Source: https://raw.githubusercontent.com/moby/profiles/main/seccomp/default.json
"""
import json
import sys

CLONE_UNTRACED = 0x00800000

profile = json.load(open(sys.argv[1]))
patched = 0
for rule in profile["syscalls"]:
    if rule["names"] == ["clone"] and rule["action"] == "SCMP_ACT_ALLOW":
        for arg in rule.get("args", []):
            if arg["op"] == "SCMP_CMP_MASKED_EQ" and arg.get("valueTwo", 0) == 0:
                arg["value"] |= CLONE_UNTRACED
                patched += 1
clone3 = [r for r in profile["syscalls"] if r["names"] == ["clone3"]]
if patched == 0 or not clone3 or clone3[0].get("errnoRet") != 38:
    sys.exit("unexpected default profile layout: review make-profile.py before using it")
json.dump(profile, sys.stdout, indent=1)
print()
