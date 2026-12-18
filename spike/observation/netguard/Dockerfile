# Holds the agent's network namespace and its firewall. The agent joins this
# namespace (network_mode: service:netguard) without NET_ADMIN, so it cannot
# change the rules.
FROM alpine:3.21
RUN apk add --no-cache iptables
COPY netguard.sh /netguard.sh
ENTRYPOINT ["sh", "/netguard.sh"]
