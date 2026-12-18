#!/bin/sh
# Egress rules for the shared namespace: only the listed proxies (and Docker's
# embedded DNS) are reachable; everything else, the host gateway included, is
# rejected. Only the filter table is touched: Docker's DNS relies on nat rules.
# ALLOW: space-separated host:port list, e.g. "proxy:3128 tokenproxy:8080"
set -eu
iptables -P OUTPUT DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -d 127.0.0.11 -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -d 127.0.0.11 -p tcp --dport 53 -j ACCEPT
for target in $ALLOW; do
  host=${target%:*} port=${target#*:}
  ip=$(getent hosts "$host" | awk '{print $1; exit}')
  [ -n "$ip" ] || { echo "netguard: cannot resolve $host" >&2; exit 1; }
  iptables -A OUTPUT -d "$ip" -p tcp --dport "$port" -j ACCEPT
done
iptables -A OUTPUT -j REJECT
ip6tables -P OUTPUT DROP 2>/dev/null || true
touch /tmp/ready
echo "netguard: rules applied"
exec sleep infinity
