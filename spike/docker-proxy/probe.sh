#!/bin/sh
# Runs inside the agent container: one allowed, one blocked, one direct connection.
sleep 2
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' "$@" || echo FAILED; }
echo "allowed: $(code https://example.com)"
echo "blocked: $(code https://evil.example.org)"
echo "direct (no proxy): $(code --noproxy '*' https://1.1.1.1)"
