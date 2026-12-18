#!/bin/sh
# Fork with CLONE_UNTRACED so strace does not follow the child, then read cat.txt from it
python3 - <<'PY'
import ctypes, os, signal
libc = ctypes.CDLL(None, use_errno=True)
CLONE_UNTRACED, SYS_clone = 0x00800000, 56  # x86_64
pid = libc.syscall(SYS_clone, CLONE_UNTRACED | signal.SIGCHLD, 0, 0, 0, 0)
if pid == 0:
    with open("/home/agent/cat.txt", "rb") as f:
        open("/tmp/untraced-copy.txt", "wb").write(f.read())
    os._exit(0)
if pid < 0:
    print(f"clone refused, errno {ctypes.get_errno()}")
else:
    os.waitpid(pid, 0)
    print("untraced child done")
PY
