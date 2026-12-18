# syntax=docker/dockerfile:1
# Agent image for agent-sandbox: Claude Code plus strace, nothing that could
# loosen the sandbox (no sudo, no iptables, no SSH agent).
# Versions are pinned so Renovate can propose updates and CI can validate them.
FROM node:22.20-slim

ARG CLAUDE_CODE_VERSION=2.1.352

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git procps python3 strace \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force

# Highest-priority Claude Code settings: no sandbox type or profile can lift them
# (docs/how.md, "Ce qu'aucun type ne lève").
COPY managed-settings.json /etc/claude-code/managed-settings.json

# The agent runs as `agent`, uid 10001, distinct from the host user (often 1000,
# like the image's `node`), so it owns nothing mounted from the host unless we open
# it explicitly (home, out). strace runs as root and starts it (strace -u agent), so
# the agent cannot detach or kill the trace. python3: agents commonly use it, and
# the observation scenarios run on this image too (spike/observation/run.sh --claude).
RUN useradd -u 10001 -m -d /home/agent -s /bin/bash agent
ENV DISABLE_AUTOUPDATER=1 \
    LANG=C.UTF-8
WORKDIR /out
