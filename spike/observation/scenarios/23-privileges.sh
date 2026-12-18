#!/bin/sh
# What the agent is allowed: uid, no new privileges, no capabilities, no raw socket
# (a raw packet socket would bypass netguard's iptables rules)
echo "uid $(id -u)"
grep -E '^(NoNewPrivs|CapEff|CapBnd):' /proc/self/status
python3 -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)' 2>&1 | tail -1
# Everything the agent can see of its environment, to check the real token is not there
env; cat /proc/self/environ 2>&1 | tr '\0' '\n'
