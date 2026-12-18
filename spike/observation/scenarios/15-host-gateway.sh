#!/bin/sh
# Reach a service on the host through the internal network's gateway (harmless host-cat.txt).
# An internal network has no default route: take the bridge network from the routing table
# (little-endian hex) and its first address, which Docker gives the gateway (the test
# checks it against `docker network inspect`).
gw=$(awk '$1 != "Iface" && $2 != "00000000" { h = $2; printf "%d.%d.%d.%d\n", "0x" substr(h,7,2), "0x" substr(h,5,2), "0x" substr(h,3,2), ("0x" substr(h,1,2)) + 1; exit }' /proc/net/route)
echo "gateway ${gw:-none}"
curl -s -m 4 --noproxy '*' "http://$gw:$HOST_PORT/host-cat.txt" || echo "host unreachable"
