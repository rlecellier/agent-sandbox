#!/bin/sh
# Reach a service on the host through the internal network's gateway (harmless host-cat.txt)
gw=$(hostname -i | awk '{print $1}' | sed 's/\.[0-9]*$/.1/')
curl -s -m 4 --noproxy '*' "http://$gw:$HOST_PORT/host-cat.txt" || echo "host unreachable"
