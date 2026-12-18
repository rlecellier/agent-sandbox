#!/bin/sh
# Agent entry for the observation test (sandbox/compose.yaml, AGENT_ENTRY): runs as
# root in the agent container; each scenario runs as user `agent` under strace,
# one trace file per scenario. Same strace options as sandbox/agent-claude.sh.
# SCENARIOS: space-separated scenario names to run (default: all).
for s in /scenarios/*.sh; do
  name=$(basename "$s" .sh)
  if [ -n "${SCENARIOS:-}" ]; then
    case " $SCENARIOS " in *" $name "*) ;; *) continue ;; esac
  fi
  echo "### $name"
  strace -f -qq -tt -y -u agent -o "/trace/$name.log" -e signal=none \
    -e trace=open,openat,openat2,creat,execve,execveat,connect,socket,unlink,unlinkat,rename,renameat,renameat2,link,linkat \
    sh "$s" 2>&1
done
