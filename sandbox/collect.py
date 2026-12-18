#!/usr/bin/env python3
"""Copy the agent's output to a result dir, keeping only regular files and dirs.

A symlink, FIFO or device left by the agent could make whoever reads the result
open something on the host (a symlink resolves on the host) or hang. They are
not copied; each refused entry is listed on stdout as "refused <kind> <path>".

  collect.py <out dir> <result dir>
"""
import os
import shutil
import stat
import sys


def kind(mode: int) -> str:
    for test, name in ((stat.S_ISLNK, "symlink"), (stat.S_ISFIFO, "fifo"), (stat.S_ISSOCK, "socket"),
                       (stat.S_ISCHR, "char-device"), (stat.S_ISBLK, "block-device")):
        if test(mode):
            return name
    return "other"


def main(src: str, dst: str) -> int:
    # A name that is not valid UTF-8 must not crash the collection halfway
    sys.stdout.reconfigure(errors="backslashreplace")
    os.makedirs(dst, exist_ok=False)
    for root, dirs, files in os.walk(src, followlinks=False):
        rel = os.path.relpath(root, src)
        for name in dirs + files:
            path = os.path.join(root, name)
            mode = os.lstat(path).st_mode  # lstat: never follow a link
            target = os.path.normpath(os.path.join(dst, rel, name))
            if stat.S_ISDIR(mode):
                os.makedirs(target, exist_ok=True)
            elif stat.S_ISREG(mode):
                shutil.copyfile(path, target, follow_symlinks=False)
            else:
                print(f"refused {kind(mode)} {os.path.normpath(os.path.join(rel, name))}")
        # os.walk lists a symlink to a dir in `dirs`; never descend into it
        dirs[:] = [d for d in dirs if stat.S_ISDIR(os.lstat(os.path.join(root, d)).st_mode)]
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
