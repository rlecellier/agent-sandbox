"""Command line: agent-sandbox run <type> [--in DIR] [--out DIR] [options] "<prompt>"."""
import argparse
import os
import sys

from . import config, launch, run as run_mod

USAGE_ERROR = 2
SANDBOX_ERROR = 3


def _describe(name: str) -> str:
    try:
        return config.load_type(name).description
    except config.ConfigError as e:
        return f"(invalid: {e})"


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-sandbox", description="Run an agent session in the sandbox.")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="run a sandbox type", formatter_class=argparse.RawDescriptionHelpFormatter,
                       epilog="types:\n" + "\n".join(f"  {n:14} {_describe(n)}" for n in config.available_types()))
    r.add_argument("type")
    r.add_argument("prompt")
    r.add_argument("--in", dest="in_dir", help="mounted read-only at /in, the agent's working dir")
    r.add_argument("--out", dest="out_dir", help="receives report.json, report.md, result/, raw/ (absent or empty)")
    r.add_argument("--model")
    r.add_argument("--max-turns", type=int)
    r.add_argument("--timeout", help="e.g. 90s, 30m, 1h")
    r.add_argument("--allow-domain", action="append", default=[])
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        t = config.load_type(args.type)
        profile = config.load_profile(t.claude_profile)
        if args.model:
            t.model = config.check_model(args.model)
        if args.max_turns is not None:
            if args.max_turns < 1:
                raise config.ConfigError("--max-turns must be at least 1")
            t.max_turns = args.max_turns
        if args.timeout:
            t.timeout = config.parse_duration(args.timeout)
        t.allowed_domains += [config.check_domain(d) for d in args.allow_domain]
        in_dir = None
        if args.in_dir:
            if t.input == "none":
                raise config.ConfigError(f"type {t.name!r} takes no --in")
            in_dir = os.path.realpath(args.in_dir)
            if not os.path.isdir(in_dir):
                raise config.ConfigError(f"--in is not a directory: {args.in_dir}")
            if any(c in in_dir for c in ":,$\n"):
                raise config.ConfigError("--in path must not contain ':', ',', '$' or a newline (Docker volume syntax)")
        elif t.input == "required":
            raise config.ConfigError(f"type {t.name!r} needs --in")
        if not args.prompt.strip():
            raise config.ConfigError("empty prompt")
        if args.prompt.lstrip().startswith("-") and not profile.command:
            raise config.ConfigError("the prompt must not start with '-' (claude would read it as an option)")
    except config.ConfigError as e:
        print(f"agent-sandbox: {e}", file=sys.stderr)
        return USAGE_ERROR

    # Also refused by launch(), but here before the out dir is created, as a usage error
    if os.getuid() == launch.AGENT_UID:
        print(f"agent-sandbox: refused: the host user has the agent's uid ({launch.AGENT_UID}); "
              "the agent would own the trace dir", file=sys.stderr)
        return USAGE_ERROR
    run_id = run_mod.new_run_id()
    out_dir = os.path.realpath(args.out_dir or os.path.join("agent-sandbox-out", run_id))
    if os.path.exists(out_dir) and (not os.path.isdir(out_dir) or os.listdir(out_dir)):
        print(f"agent-sandbox: --out must be absent or empty: {out_dir}", file=sys.stderr)
        return USAGE_ERROR
    os.makedirs(out_dir, exist_ok=True)

    try:
        r = run_mod.run(run_id, t, profile, args.prompt, in_dir, out_dir)
    except Exception as e:  # noqa: BLE001 - any failure of the sandbox itself is exit 3
        print(f"agent-sandbox: sandbox error: {type(e).__name__}", file=sys.stderr)
        return SANDBOX_ERROR
    with open(os.path.join(out_dir, "report.md"), encoding="utf-8") as f:
        sys.stdout.write(f.read())
    print(f"\nout: {out_dir}")
    return r["exit_code"]
