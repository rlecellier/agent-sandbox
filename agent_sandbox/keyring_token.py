#!/usr/bin/env python3
"""Keep the sandbox's Claude token in the GNOME keyring (libsecret).

  keyring_token.py store  < token-file   # reads the token on stdin
  keyring_token.py lookup                # prints the token on stdout, exit 1 if absent
  keyring_token.py clear
"""
import sys

import gi

gi.require_version("Secret", "1")
from gi.repository import Secret  # noqa: E402

SCHEMA = Secret.Schema.new(
    "dev.agent-sandbox.token",
    Secret.SchemaFlags.NONE,
    {"service": Secret.SchemaAttributeType.STRING, "account": Secret.SchemaAttributeType.STRING},
)
ATTRS = {"service": "agent-sandbox", "account": "claude-oauth-token"}


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "store":
        token = sys.stdin.read().strip().removeprefix("CLAUDE_CODE_OAUTH_TOKEN=")
        if not token.startswith("sk-ant-oat"):
            print("refused: does not look like a claude setup-token", file=sys.stderr)
            return 2
        Secret.password_store_sync(SCHEMA, ATTRS, Secret.COLLECTION_DEFAULT,
                                   "agent-sandbox: Claude token (setup-token)", token, None)
        return 0
    if cmd == "lookup":
        token = Secret.password_lookup_sync(SCHEMA, ATTRS, None)
        if not token:
            print("no token in keyring: run `claude setup-token`, then agent_sandbox/keyring_token.py store", file=sys.stderr)
            return 1
        sys.stdout.write(token)
        return 0
    if cmd == "clear":
        Secret.password_clear_sync(SCHEMA, ATTRS, None)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
