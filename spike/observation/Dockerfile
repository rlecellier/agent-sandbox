# Test agent image: no model, just the tools the scenarios use, plus strace.
# The agent's uid (10001) differs from the host user's, so it owns nothing mounted
# from the host unless we open it explicitly (home, out).
FROM alpine:3.21
RUN apk add --no-cache strace curl python3 openssh-client netcat-openbsd \
 && adduser -D -u 10001 -h /home/agent agent
