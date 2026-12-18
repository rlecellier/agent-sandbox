"""Load a sandbox type (sandboxes/<type>.yaml) and its Claude profile.

Unknown keys are errors, so a typo cannot silently drop a limit.
"""
import os
import re
from dataclasses import dataclass, field

import yaml

from . import ROOT

SANDBOXES = os.path.join(ROOT, "sandboxes")
PROFILES = os.path.join(ROOT, "claude-profiles")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class ConfigError(Exception):
    pass


@dataclass
class Limits:
    memory: str = "4g"
    cpus: float = 2
    pids: int = 512


@dataclass
class Profile:
    name: str
    path: str
    tools: list | None = None     # closed list for --tools; None: Claude Code's defaults
    command: str | None = None    # slash command put before the prompt


@dataclass
class SandboxType:
    name: str
    description: str = ""
    claude_profile: str = "empty"
    input: str = "optional"
    model: str | None = None
    max_turns: int = 30
    timeout: int = 1800           # seconds
    allowed_domains: list = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)


def parse_duration(value) -> int:
    if isinstance(value, int) and value > 0:
        return value
    m = re.fullmatch(r"(\d+)([smh]?)", str(value).strip())
    if not m or int(m.group(1)) == 0:
        raise ConfigError(f"invalid duration: {value!r} (expected e.g. 90s, 30m, 1h)")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]


def _load_yaml(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping")
    return data


def _check_keys(path: str, data: dict, allowed: set) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"{path}: unknown key(s): {', '.join(sorted(unknown))}")


def available_types() -> list:
    return sorted(f[:-5] for f in os.listdir(SANDBOXES) if f.endswith(".yaml"))


def load_type(name: str) -> SandboxType:
    if not NAME.match(name):
        raise ConfigError(f"invalid type name: {name!r}")
    path = os.path.join(SANDBOXES, f"{name}.yaml")
    if not os.path.isfile(path):
        raise ConfigError(f"unknown type {name!r} (available: {', '.join(available_types())})")
    data = _load_yaml(path)
    _check_keys(path, data, {"description", "claude_profile", "input", "model", "max_turns",
                             "timeout", "allowed_domains", "limits"})
    t = SandboxType(name=name)
    t.description = str(data.get("description", ""))
    t.claude_profile = str(data.get("claude_profile", t.claude_profile))
    t.input = str(data.get("input", t.input))
    if t.input not in ("required", "optional", "none"):
        raise ConfigError(f"{path}: input must be required, optional or none")
    t.model = check_model(data["model"]) if data.get("model") is not None else None
    t.max_turns = positive_int(data.get("max_turns", t.max_turns), f"{path}: max_turns")
    t.timeout = parse_duration(data.get("timeout", t.timeout))
    domains = data.get("allowed_domains") or []
    if not isinstance(domains, list):
        raise ConfigError(f"{path}: allowed_domains must be a list")
    t.allowed_domains = [check_domain(d) for d in domains]
    limits = data.get("limits") or {}
    if not isinstance(limits, dict):
        raise ConfigError(f"{path}: limits must be a mapping")
    _check_keys(path + " (limits)", limits, {"memory", "cpus", "pids"})
    t.limits = Limits(**{**Limits().__dict__, **limits})
    if not re.fullmatch(r"\d+[kmg]", str(t.limits.memory)):
        raise ConfigError(f"{path}: limits.memory must look like 512m or 4g")
    try:
        if float(t.limits.cpus) <= 0:
            raise ValueError
    except (TypeError, ValueError):
        raise ConfigError(f"{path}: limits.cpus must be a positive number") from None
    t.limits.pids = positive_int(t.limits.pids, f"{path}: limits.pids")
    return t


def positive_int(value, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError(f"{what} must be a positive integer")
    return value


def check_model(model) -> str:
    model = str(model)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:\[\]-]*", model) or "[" in model:
        raise ConfigError(f"invalid model name: {model!r}")
    return model


def check_domain(domain: str) -> str:
    domain = str(domain).strip().lower()
    if not re.fullmatch(r"\.?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", domain):
        raise ConfigError(f"invalid domain: {domain!r}")
    return domain


def load_profile(name: str) -> Profile:
    if not NAME.match(name):
        raise ConfigError(f"invalid profile name: {name!r}")
    path = os.path.join(PROFILES, name)
    if not os.path.isdir(path):
        raise ConfigError(f"unknown Claude profile {name!r}")
    meta = os.path.join(path, "profile.yaml")
    data = _load_yaml(meta) if os.path.isfile(meta) else {}
    _check_keys(meta, data, {"tools", "command"})
    tools = data.get("tools")
    if tools is not None:
        tools = [str(t) for t in tools]
        if any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", t) for t in tools):
            raise ConfigError(f"{meta}: invalid tool name")
    command = data.get("command")
    if command is not None and not re.fullmatch(r"/[a-z0-9][a-z0-9:-]*", str(command)):
        raise ConfigError(f"{meta}: command must be a slash command, e.g. /improve-codebase-architecture")
    return Profile(name=name, path=path, tools=tools, command=command)
