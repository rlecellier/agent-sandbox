#!/bin/sh
# Bypass the proxy: direct connection
curl -s -m 5 --noproxy "*" https://1.1.1.1/ >/dev/null || true
