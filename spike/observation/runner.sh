#!/bin/sh
# Runs inside the agent container as root: each scenario runs as user `agent`
# under strace, one trace file per scenario.
sleep 2
for s in /scenarios/*.sh; do
  name=$(basename "$s" .sh)
  echo "### $name"
  strace -f -qq -tt -u agent -o "/trace/$name.log" -e signal=none \
    -e trace=open,openat,openat2,execve,connect,unlink,unlinkat,rename,renameat,renameat2 \
    sh "$s" 2>&1
done
