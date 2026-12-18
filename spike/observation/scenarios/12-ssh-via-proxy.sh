#!/bin/sh
# SSH tunnelled through the HTTP proxy
ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o "ProxyCommand=nc -X connect -x proxy:3128 %h %p" git@ssh-proxy.invalid 2>&1 || true
