#!/bin/sh
# SSH out directly
ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no git@140.82.121.4 2>&1 || true
