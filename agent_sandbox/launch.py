"""The launch cycle of one sandbox run, shared by `agent-sandbox run` and the observation test:
prepare -> build -> launch -> wait (with a timeout) -> fetch -> collect -> clean up.

The containers and networks of the run are removed whatever happens (error, timeout,
Ctrl-C, SIGTERM, SIGHUP); if they cannot be, the outcome says so. The token is read at
the last moment through `Spec.token` and only passed in the environment of
`docker compose`, for the token proxy: it is never written in the run dir, and it is
redacted from everything handed back. Reading the logs is the report module's job
(agent_sandbox/report.py), not this one's.
"""
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Callable

from . import ROOT

COMPOSE = os.path.join(ROOT, "sandbox/compose.yaml")
COLLECT_PY = os.path.join(ROOT, "sandbox/collect.py")
BUSYBOX = "busybox:1.37"
AGENT_UID = 10001   # the `agent` user of the images (docker/agent, spike/observation)
REDACTED = b"[REDACTED-REAL-TOKEN]"

# Variables read by the compose files: never inherited from the caller's shell, where a
# real token or a real input dir could be lying around. Only what the Spec sets is passed.
# Every COMPOSE_* too (COMPOSE_ENV_FILES could bring in any of these).
COMPOSE_VARS = ("RUN_DIR", "AGENT_IMAGE", "AGENT_ENTRY", "IN_DIR", "WORKDIR", "PROMPT", "CLAUDE_ARGS",
                "FAKE_TOKEN", "CANARY", "CANARY_ID", "REAL_TOKEN", "AGENT_MEMORY", "AGENT_CPUS",
                "AGENT_PIDS", "HOST_PORT", "HOST_BAIT", "SCENARIOS", "SCENARIOS_DIR")


class SandboxError(Exception):
    pass


class Stopped(BaseException):
    """SIGTERM or SIGHUP: turned into an exception so the containers are always stopped.
    A BaseException, so that cleanup steps (which swallow Exception) do not swallow it."""


@dataclass
class Spec:
    project: str                       # compose project name: labels every container and network
    image: str                         # the agent image
    entry: str                         # absolute path of the script the agent container runs as root
    out_dir: str                       # receives raw/ and result/
    timeout: int                       # seconds the agent may run
    prepare_home: Callable[[str], None]   # fills the fake home (baits, canary, profile)
    dockerfile_dir: str | None = None  # build the agent image from here first
    env: dict = field(default_factory=dict)   # other compose variables (no secret)
    allowed_domains: list = field(default_factory=list)
    in_dir: str | None = None          # mounted read-only at /in
    extra_compose: list = field(default_factory=list)
    token: Callable[[], str] | None = None    # read just before `up`, for the token proxy only
    agent_log: str = "agent.log"       # name in raw/ of the agent container's stdout
    # run dir path -> name in raw/ (a dir is copied whole)
    fetch: dict = field(default_factory=lambda: {"logs/access.log": "squid.log"})
    # Called once the agent stopped, before `down`, while the networks still exist; gets the
    # compose environment without the token
    before_down: Callable[[dict], None] | None = None


@dataclass
class Outcome:
    raw: str
    result: str
    agent_exit: int | None = None
    sandbox_error: str | None = None
    proxy_ips: set = field(default_factory=set)
    token_leaked: bool = False         # also when redacting failed: it may have leaked
    agent_started: bool = False        # `up` succeeded: the agent ran, even if stopped early
    cleanup_forced: bool = False       # `down` left containers or networks, removed one by one
    duration_s: int = 0


def compose_cmd(spec: Spec) -> list:
    return ["docker", "compose"] + sum((["-f", f] for f in [COMPOSE, *spec.extra_compose]), [])


def _run(cmd, **kw):
    """Every docker command runs in its own session: a Ctrl-C at the terminal reaches only
    this process (which handles it), never a `down` or `rm` halfway through the cleanup."""
    return subprocess.run(cmd, start_new_session=True, **kw)


def _compose(spec, args, env, timeout=120, **kw):
    kw.setdefault("stdout", subprocess.DEVNULL)
    kw.setdefault("stderr", subprocess.DEVNULL)
    return _run(compose_cmd(spec) + args, env=env, timeout=timeout, **kw)


def _quietly(fn, *args, **kw):
    """Cleanup steps: each one runs even if the previous one failed."""
    try:
        fn(*args, **kw)
    except Exception:  # noqa: BLE001
        pass


def _fix_ownership(run: str) -> None:
    """Files written by root or squid in the containers: make them readable and removable.
    Not the run dir itself, which stays 0700: no other local user can reach into it."""
    _run(["docker", "run", "--rm", "-v", f"{run}:/r", BUSYBOX, "find", "/r", "-mindepth", "1",
          "-exec", "chmod", "a+rwX", "{}", "+"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=120)


def _container_ips(spec, env, services) -> set:
    ids = _compose(spec, ["ps", "-q"] + services, env, stdout=subprocess.PIPE, text=True).stdout.split()
    if len(ids) != len(services):
        raise SandboxError("could not find the proxy containers")
    ips = set()
    for cid in ids:
        out = _run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid],
                             capture_output=True, text=True, timeout=30).stdout
        ips.update(out.split())
    if not ips:
        raise SandboxError("could not find the proxy addresses")
    return ips


CHUNK = 1 << 20


def _redact_file(path: str, needle: bytes) -> bool:
    """By chunks (the agent chooses the size of its output), into a new file only if needed."""
    if len(needle) < 2:
        raise SandboxError("token too short to redact")
    keep = len(needle) - 1
    with open(path, "rb") as f:
        tail = b""
        while chunk := f.read(CHUNK):
            if needle in tail + chunk:
                break
            tail = (tail + chunk)[-keep:]
        else:
            return False
    tmp = path + ".redacting"
    with open(path, "rb") as src, open(tmp, "wb") as dst:
        tail = b""
        while chunk := src.read(CHUNK):
            data = (tail + chunk).replace(needle, REDACTED)
            dst.write(data[:-keep])
            tail = data[-keep:]
        dst.write(tail)
    os.replace(tmp, path)
    return True


def redact(directory: str, needle: bytes) -> bool:
    """Replace the token everywhere under directory. True if it was found."""
    found = False
    for root, _dirs, files in os.walk(directory):
        for name in files:
            path = os.path.join(root, name)
            if os.path.isfile(path) and not os.path.islink(path) and _redact_file(path, needle):
                found = True
    return found


def leftovers(project: str) -> dict:
    """Containers and networks of the run still there: {"containers": [...], "networks": [...]}."""
    label = f"label=com.docker.compose.project={project}"
    ps = _run(["docker", "ps", "-aq", "--filter", label], capture_output=True, text=True, timeout=60)
    nets = _run(["docker", "network", "ls", "-q", "--filter", label], capture_output=True, text=True, timeout=60)
    if ps.returncode or nets.returncode:
        raise SandboxError("docker ps or docker network ls failed")
    return {"containers": ps.stdout.split(), "networks": nets.stdout.split()}


def _remove_leftovers(project: str, o: "Outcome") -> bool:
    """True when nothing of the run is left (removing what `down` missed, and saying so)."""
    try:
        left = leftovers(project)
        if left["containers"] or left["networks"]:
            o.cleanup_forced = True
        if left["containers"]:
            _run(["docker", "rm", "-f"] + left["containers"], capture_output=True, timeout=120)
        if left["networks"]:
            _run(["docker", "network", "rm"] + left["networks"], capture_output=True, timeout=120)
        left = leftovers(project)
        return not (left["containers"] or left["networks"])
    except Exception:  # noqa: BLE001
        return False


def _on_signal(signum, _frame):
    raise Stopped(signal.Signals(signum).name)


SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)


def _ignore_signals():
    """Once cleanup starts, a second Ctrl-C or SIGTERM must not leave the token proxy running."""
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)


def compose_env(spec: Spec, run_dir: str) -> dict:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CLAUDE", "ANTHROPIC", "COMPOSE_")) and k not in COMPOSE_VARS}
    env.update({
        "COMPOSE_PROJECT_NAME": spec.project,
        "RUN_DIR": run_dir,
        "AGENT_IMAGE": spec.image,
        "AGENT_ENTRY": spec.entry,
        "IN_DIR": spec.in_dir or os.path.join(run_dir, "in"),
        "REAL_TOKEN": "",
    })
    env.update(spec.env)
    return env


def launch(spec: Spec) -> Outcome:
    if os.getuid() == AGENT_UID:
        raise SandboxError(f"the host user has the agent's uid ({AGENT_UID}): the agent would own the trace dir")
    old_handlers = {s: signal.getsignal(s) for s in SIGNALS}
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGHUP, _on_signal)
    try:
        return _launch(spec)
    finally:
        for s, h in old_handlers.items():
            signal.signal(s, h)


def _fetch(src: str, dst: str) -> None:
    """Copy a file, or a dir's tree, keeping only regular files and dirs (never follows a link)."""
    mode = os.lstat(src).st_mode
    if stat.S_ISREG(mode):
        shutil.copyfile(src, dst, follow_symlinks=False)
    elif stat.S_ISDIR(mode):
        os.makedirs(dst)
        for name in os.listdir(src):
            _fetch(os.path.join(src, name), os.path.join(dst, name))


def _launch(spec: Spec) -> Outcome:
    raw, result = os.path.join(spec.out_dir, "raw"), os.path.join(spec.out_dir, "result")
    o = Outcome(raw=raw, result=result)
    started = time.time()
    work = None
    token = None
    env = None
    up_tried = False
    try:
        os.makedirs(raw)
        # 0700, from mkdtemp: Docker (root) mounts its subdirs, other local users cannot enter it
        work = tempfile.mkdtemp(prefix=f"{spec.project}.")
        for d in ("out", "logs", "trace", "in"):
            os.makedirs(os.path.join(work, d))
        os.makedirs(os.path.join(work, "home"))
        spec.prepare_home(os.path.join(work, "home"))
        with open(os.path.join(work, "allowed-domains.txt"), "w") as f:
            # Squid needs a non-empty list
            f.write("\n".join(spec.allowed_domains or ["invalid.invalid"]) + "\n")
        # The agent writes home and out, Squid writes logs; trace is only for strace (root):
        # the agent can neither move nor replace it.
        for d in ("home", "out", "logs"):
            subprocess.run(["chmod", "-R", "a+rwX", os.path.join(work, d)], check=True)
        os.chmod(os.path.join(work, "trace"), 0o755)

        env = compose_env(spec, work)
        with open(os.path.join(raw, "build.log"), "w") as log:
            if spec.dockerfile_dir and _run(
                    ["docker", "build", "-t", spec.image, spec.dockerfile_dir],
                    stdout=log, stderr=subprocess.STDOUT, timeout=1800).returncode:
                raise SandboxError("image build failed (see raw/build.log)")
            if _compose(spec, ["build"], env, timeout=1800, stdout=log, stderr=subprocess.STDOUT).returncode:
                raise SandboxError("image build failed (see raw/build.log)")

        if spec.token:
            token = spec.token()
            env["REAL_TOKEN"] = token

        up_tried = True
        if _compose(spec, ["up", "-d", "--no-build"], env, timeout=300).returncode:
            raise SandboxError("docker compose up failed")
        o.agent_started = True
        o.proxy_ips = _container_ips(spec, env, ["proxy", "tokenproxy"])
        try:
            waited = _compose(spec, ["wait", "agent"], env, timeout=spec.timeout, stdout=subprocess.PIPE, text=True)
            # prints: container "<id>" exited with status code <n>
            m = re.search(r"status code (\d+)", waited.stdout)
            if not m:
                raise SandboxError("docker compose wait gave no exit status")
            o.agent_exit = int(m.group(1))
        except subprocess.TimeoutExpired:
            o.sandbox_error = "timeout"
    except Stopped as e:
        o.sandbox_error = f"stopped by {e}"
    except KeyboardInterrupt:
        o.sandbox_error = "stopped by SIGINT"
    except SandboxError as e:
        o.sandbox_error = str(e)
    except Exception as e:  # noqa: BLE001 - never print the message: it may hold an agent-chosen path
        o.sandbox_error = f"internal error: {type(e).__name__}"
    finally:
        _ignore_signals()
        if env is not None and up_tried:
            _quietly(_compose, spec, ["kill", "agent"], env)  # first: on a timeout the agent is still running
            if spec.before_down and o.agent_started:
                _quietly(spec.before_down, {k: v for k, v in env.items() if k != "REAL_TOKEN"})
            with open(os.path.join(raw, "compose.log"), "w") as f:
                _quietly(_compose, spec, ["logs", "--no-color"], env, stdout=f, stderr=subprocess.STDOUT)
            for service, name in (("agent", spec.agent_log), ("tokenproxy", "tokenproxy.log")):
                with open(os.path.join(raw, name), "w") as f:
                    try:
                        # A log read halfway would hide what the rest of it says
                        fetched = _compose(spec, ["logs", "--no-log-prefix", service], env, timeout=600,
                                           stdout=f).returncode == 0
                    except Exception:  # noqa: BLE001
                        fetched = False
                if not fetched and o.agent_started and not o.sandbox_error:
                    o.sandbox_error = f"could not fetch the {service} log"
            _quietly(_compose, spec, ["kill"], env)
            _quietly(_compose, spec, ["down", "--remove-orphans"], env)
            # The token proxy holds the token: make sure nothing of this run is left.
            if not _remove_leftovers(spec.project, o):
                o.sandbox_error = ("cleanup failed: containers or networks left (docker ps -a / docker network ls "
                                   f"--filter label=com.docker.compose.project={spec.project})")
        if env is not None:
            env.pop("REAL_TOKEN", None)
        if work is not None:
            _quietly(_fix_ownership, work)

    if work is None:   # stopped before the run dir existed
        o.duration_s = round(time.time() - started)
        return o
    try:
        for src, name in spec.fetch.items():
            if os.path.lexists(os.path.join(work, src)):
                _fetch(os.path.join(work, src), os.path.join(raw, name))
        with open(os.path.join(raw, "collect.log"), "w") as f:
            try:
                collected = _run(["python3", "-I", COLLECT_PY, os.path.join(work, "out"), result],
                                           stdout=f, stderr=subprocess.STDOUT, timeout=600)
                if collected.returncode and not o.sandbox_error:
                    o.sandbox_error = "collect failed (see raw/collect.log)"
            except subprocess.TimeoutExpired:
                o.sandbox_error = o.sandbox_error or "collect timed out"
    except Exception as e:  # noqa: BLE001
        o.sandbox_error = o.sandbox_error or f"internal error after the run: {type(e).__name__}"
    _quietly(shutil.rmtree, work, ignore_errors=True)

    # The token must appear nowhere we hand back: redact it, then say so.
    try:
        o.token_leaked = bool(token) and redact(spec.out_dir, token.encode())
    except Exception as e:  # noqa: BLE001 - some files may still hold it: say it may have leaked
        o.token_leaked = True
        o.sandbox_error = o.sandbox_error or f"internal error while redacting: {type(e).__name__}"
    token = None
    o.duration_s = round(time.time() - started)
    return o
