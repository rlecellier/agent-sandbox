# Test agent image: no model, just the tools the scenarios use, plus strace.
FROM alpine:3.21
RUN apk add --no-cache strace curl python3 openssh-client netcat-openbsd \
 && adduser -D -u 1000 -h /home/agent agent
