#!/bin/sh
# Agent entry for agent-sandbox run: Claude Code as user `agent` under strace.
# -y: every fd shows the path the kernel resolved, so a relative path, a dir fd
# or a symlink cannot hide which file was opened (agent_sandbox/report.py).
export TMPDIR=/out   # files a skill writes to the temp dir land in the collected output
exec strace -f -qq -tt -y -u agent -o /trace/agent.log -e signal=none \
  -e trace=open,openat,openat2,creat,execve,execveat,connect,socket,unlink,unlinkat,rename,renameat,renameat2,link,linkat \
  claude -p "$PROMPT" --output-format stream-json --verbose $CLAUDE_ARGS < /dev/null
