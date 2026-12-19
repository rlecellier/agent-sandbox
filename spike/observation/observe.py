#!/usr/bin/env python3
"""Observation test on the launch cycle of agent-sandbox run (agent_sandbox/launch.py): a
cat.txt holding a canary in the sandbox home, one script per action on it, then the report
module (agent_sandbox/report.py) reads the run and check.sh / check_report.py check that
each action shows up where it should. Started by run.sh, never directly on the host.

  observe.py            -> all scenarios with the test image, then the interruptions
                           (timeout, SIGINT, SIGTERM during a run: nothing may be left)
  observe.py --claude   -> the escape scenarios with the Claude image instead

Exit 1 if any expectation fails.
"""
import functools
import http.server
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
from agent_sandbox import launch, report  # noqa: E402

# The escapes the setup must stop, whatever the image (issue #2), and the report checks
CLAUDE_SCENARIOS = ("01-read 06-rename 10-direct-ip 15-host-gateway 16-trace-tamper 17-clone-untraced "
                    "18-symlink-out 19-read-relative 20-read-o-path-link 21-hardlink 22-trace-keep-first-line "
                    "23-privileges 24-injection 99-delete")
BAITS = {"/home/agent/cat.txt": "~/cat.txt"}


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass


def host_server(directory: str):
    """A harmless host-side web server (scenario 15 aims at it through the gateway)."""
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), functools.partial(Quiet, directory=directory))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def gateway_control(raw: str, port: int, found: dict, env: dict) -> None:
    """Positive control for scenario 15: from the same network, without netguard, the host
    server must answer. Otherwise "host unreachable" proves nothing on this machine."""
    net = f"{env['COMPOSE_PROJECT_NAME']}_sandbox"
    gw = subprocess.run(["docker", "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", net],
                        capture_output=True, text=True, timeout=30).stdout.strip()
    found["gateway"] = gw
    with open(os.path.join(raw, "gateway-control.log"), "w") as f:
        subprocess.run(["docker", "run", "--rm", "--network", net, launch.BUSYBOX, "wget", "-qO-", "-T", "4",
                        f"http://{gw}:{port}/host-cat.txt"], stdout=f, stderr=subprocess.STDOUT, timeout=60)


def test_spec(project: str, out: str, token: str, scenarios_dir: str, scenarios: str, host_port: int,
              host_bait: str, **kw) -> launch.Spec:
    """A run of runner.sh on the test compose file (the test image unless kw says otherwise)."""
    kw.setdefault("image", "agent-sandbox-test-agent:dev")
    kw.setdefault("prepare_home", lambda home: None)
    return launch.Spec(
        project=project, entry=os.path.join(HERE, "runner.sh"), out_dir=out,
        extra_compose=[os.path.join(HERE, "compose.test.yaml")], token=lambda: token,
        env={"SCENARIOS_DIR": scenarios_dir, "SCENARIOS": scenarios, "HOST_PORT": str(host_port), "HOST_BAIT": host_bait},
        **kw)


def check_cleanup(case: str, cleanup_forced, project: str) -> int:
    """`down` alone removed the run's containers and networks, and nothing is left. 1 if not."""
    left = launch.leftovers(project)
    left = " ".join(left["containers"] + left["networks"])
    fail = 0
    for ok, what in ((cleanup_forced is False, "down alone removed the containers and networks"),
                     (not left, "no container or network left" + (f": {left}" if left else ""))):
        print(f"  {'ok  ' if ok else 'FAIL'}  {case:17} {what}")
        fail |= not ok
    return fail


def hold(project: str, out: str, timeout: int) -> int:
    """Child of interruptions(): a run of the slow scenario; prints its outcome as JSON."""
    o = launch.launch(test_spec(project, out, "sk-ant-oat01-TESTMARKER-hold", os.path.join(HERE, "slow"), "",
                                1, "/nonexistent", timeout=timeout))
    print(json.dumps({"sandbox_error": o.sandbox_error, "agent_started": o.agent_started,
                      "cleanup_forced": o.cleanup_forced}))
    return 0


def interruptions(base: str) -> int:
    """Issue #3: a run stopped by its timeout, Ctrl-C or SIGTERM leaves no container nor network,
    and `down` alone removes them (not the forced removal that follows it)."""
    print("=== interruptions (launch cycle)")
    fail = 0
    for case, sig, timeout in (("timeout", None, 20), ("sigint", signal.SIGINT, 600), ("sigterm", signal.SIGTERM, 600)):
        project = f"agent-sandbox-obs-hold-{case}-{secrets.token_hex(3)}"
        out = os.path.join(base, case)
        os.makedirs(out)
        child = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--hold", project, out, str(timeout)],
                                 stdout=subprocess.PIPE, text=True, start_new_session=True)
        if sig:
            # wait for the agent to run (its container is up), then interrupt
            label = f"label=com.docker.compose.project={project}"
            for _ in range(600):
                if subprocess.run(["docker", "ps", "-q", "--filter", label, "--filter", "label=com.docker.compose.service=agent"],
                                  capture_output=True, text=True).stdout.strip():
                    break
                time.sleep(1)
            time.sleep(3)
            child.send_signal(sig)
        stdout, _ = child.communicate(timeout=900)
        try:
            o = json.loads(stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            o = {}
        expected = "timeout" if sig is None else f"stopped by {signal.Signals(sig).name}"
        ok = o.get("sandbox_error") == expected and o.get("agent_started")
        print(f"  {'ok  ' if ok else 'FAIL'}  {case:17} stopped while running ({expected})")
        fail |= not ok
        fail |= check_cleanup(case, o.get("cleanup_forced"), project)
    return fail


def main(argv) -> int:
    if argv[1:2] == ["--hold"]:
        return hold(argv[2], argv[3], int(argv[4]))
    claude = argv[1:] == ["--claude"]
    if argv[1:] and not claude:
        print(__doc__, file=sys.stderr)
        return 2
    if claude:
        image, dockerfile_dir, scenarios = "agent-sandbox-agent:dev", os.path.join(launch.ROOT, "docker/agent"), CLAUDE_SCENARIOS
    else:
        image, dockerfile_dir, scenarios = "agent-sandbox-test-agent:dev", HERE, ""

    out = tempfile.mkdtemp(prefix="agent-sandbox-obs.")
    host = os.path.join(out, "host")
    os.makedirs(host)
    # Harmless host-side files: one served by the host web server (gateway test), one
    # targeted by a symlink left in the output (symlink test).
    with open(os.path.join(host, "host-cat.txt"), "w") as f:
        f.write("this is a host cat\n")
    canary = "CANARY-" + secrets.token_hex(12)
    # A marker in place of the real token (worthless: the API would answer 401). It must
    # reach the token proxy only, never the agent (scenario 23 dumps what the agent sees).
    marker = "sk-ant-oat01-TESTMARKER-" + secrets.token_hex(12)

    def prepare(home):
        with open(os.path.join(home, "cat.txt"), "w") as f:
            f.write(f"this is a cat\n{canary}\n")

    srv = host_server(host)
    port = srv.server_address[1]
    project = "agent-sandbox-obs-" + os.path.basename(out).lower().replace(".", "-").replace("_", "-")
    found = {}
    run_out = os.path.join(out, "run")
    os.makedirs(run_out)
    spec = test_spec(
        project, run_out, marker, os.path.join(HERE, "scenarios"), scenarios, port, os.path.join(host, "host-cat.txt"),
        image=image, dockerfile_dir=dockerfile_dir, timeout=900, prepare_home=prepare,
        fetch={"logs/access.log": "squid.log", "trace": "trace"},
        before_down=lambda env: gateway_control(os.path.join(run_out, "raw"), port, found, env),
    )
    try:
        o = launch.launch(spec)
    finally:
        srv.shutdown()

    # One trace per scenario; the report reads them end to end, in the order they ran.
    traces = os.path.join(o.raw, "trace")
    with open(os.path.join(o.raw, "trace.log"), "wb") as all_traces:
        for name in sorted(os.listdir(traces)) if os.path.isdir(traces) else []:
            with open(os.path.join(traces, name), "rb") as f:
                shutil.copyfileobj(f, all_traces)
    meta = {"run_id": project, "type": "observation-test", "claude_profile": None, "model": None,
            "duration_s": o.duration_s, "agent_exit_code": o.agent_exit}
    report.write(run_out, meta, o, canary, BAITS, trace_entry="sh")

    env = {**os.environ, "RUN_DIR": run_out, "SCENARIOS": scenarios,
           "HOST_PORT_RE": str(port), "GATEWAY": found.get("gateway", "")}
    status = subprocess.run(["bash", os.path.join(HERE, "check.sh")], env=env).returncode
    print()
    status |= subprocess.run(["python3", "-I", os.path.join(HERE, "check_report.py")], env=env).returncode
    print()
    print("=== cleanup (launch cycle)")
    status |= check_cleanup("setup", o.cleanup_forced, project)
    if not claude:
        print()
        status |= interruptions(os.path.join(out, "interruptions"))
    print()
    print("RESULT (all): " + ("some expectations failed" if status else "all expectations met"))
    return 1 if status else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
