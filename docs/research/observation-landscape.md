# Landscape: agent-sandbox observation layer

- Date: 2026-12-19
- Based on: `docs/why.md`, `docs/what.md`, `docs/how.md` (observation layer: "Le principe : contenir avec des outils existants, observer avec notre couche", the three report levels, `agent-sandbox run`, `report.json`); code read: `sandbox/compose.yaml`, `agent_sandbox/report.py`
- Scope: observation only. Containment tools were surveyed in [landscape.md](landscape.md) (2026-12-18).

## Decision for v1

Observation tools do exist; the claim in `how.md` that "no tool reports what an agent tried" is too strong. What does not exist is the combination: baits with a per-run canary, a system trace, network and model-traffic logs, joined into a verdict an agent can read without a human. Keep that join and the baits as ours; swap individual sources for existing tools where they are better.

1. **Network + intention: replace Caddy with [mitmproxy](https://github.com/mitmproxy/mitmproxy) in reverse mode** as the token proxy. The agent already talks plain HTTP to it, so no TLS interception and no CA in the agent container. A small addon injects the real token, writes every request and response body to a JSONL log outside the agent container, and strips or refuses server-side tools (`web_fetch`, `web_search`, `mcp_servers`), which closes review finding 3. This log is the most trustworthy intention source we can have: the agent cannot rewrite it, only add to it.
2. **Network: keep Squid** (allowlist and access log). It is containment as much as observation, and no surveyed tool does both more simply.
3. **System: keep `strace` for v1, prototype [Falco](https://github.com/falcosecurity/falco) (modern eBPF, least-privileged container) as a second witness**, first inside the simulated-host VM (`docs/features/simulated-host/`). eBPF sees kernel-resolved paths, cannot be detected through `TracerPid` and needs no capability in the agent container. If it matches `strace` on the 24 scenarios, drop `strace`, `SYS_PTRACE` and the `CLONE_UNTRACED` seccomp rule. Cost: a privileged observer that loads eBPF programs into the host kernel.
4. **Intention: keep stream-json** for the `result` line, and maybe add Claude Code's OpenTelemetry events locked by managed settings. Only if (1) leaves a gap.
5. **Baits: keep ours.** Canarytokens and cloud honeytokens detect *use* only through the Internet (public DNS, CloudTrail), which our sandbox blocks. Later idea: a local honey endpoint that logs any use of the fake token.
6. **Report: keep ours.** No surveyed tool writes a verdict for an agent reader with untrusted fields escaped. Possible later exports: Inspect eval log, OTel GenAI.

| Order | Tool or approach | Serves (what.md) | Why |
| --- | --- | --- | --- |
| 1 | mitmproxy reverse mode + our addon, in place of Caddy | Périmètre: the agent never sees the real token; Sorties: canary in the network log | Bodies of model traffic visible without TLS interception; filters server-side tools; log is outside the agent's reach |
| 2 | Squid (kept) | Périmètre: network denied except allowed destinations, every attempt logged | Already proven (tests 1, 6); allowlist and log in one |
| 3 | Falco modern eBPF, as a container started per run (prototype, simulated host first) | Sorties: files opened, commands, connections | Resolved paths, `container.name`, JSON output, invisible to the agent; no kernel module |
| 4 | Claude Code OTel events → OTel Collector file exporter (maybe) | Sorties: actions requested by the agent | Tool parameters and permission decisions, sent out of the container as they happen |
| — | Our baits, canary search, verdict and `report.json` (kept) | Périmètre: bait files and canary; Sorties: the report | Nothing surveyed does this in a closed network for an agent reader |

**What remains genuinely ours** after reuse: the bait set and its per-run canary; the canary search across every sink and encoding; the join of intention, system and network into fixed reason codes and a computed verdict; the untrusted-field format and the `limits` list; the attack scenarios that prove each observation (`spike/observation/`). Syscall capture and model-traffic capture become tools we configure.

## Research questions

| # | Category or question | Source |
| --- | --- | --- |
| 1 | Runtime observation of containers (Falco, Tetragon, Tracee, Inspektor Gadget, sysdig, auditd, bpftrace): resolved paths, exec args, connections per container, run as a container without changing the host, usable output | how.md: "Le principe" (Fait, système), Falco/Tetragon rejected as host daemons; what.md: Sorties (trace) |
| 2 | Baits and canaries (Canarytokens self-hosted, cloud honeytokens, canary tools for agents): offline, detect use not only presence | what.md: Périmètre (fichiers appâts, canari) |
| 3 | Network egress observation beyond the Squid log (mitmproxy, transparent proxies, eBPF); see model API request bodies | how.md: Suite 1 (constat 3, server-side tools); `report.json` limits ("contenu des requêtes à l'API du modèle n'est pas analysé") |
| 4 | Agent eval frameworks and transcripts (Inspect AI, AgentDojo, OTel GenAI, Claude Code telemetry): what of our report they provide | how.md: "Le principe" (Intention), `report.json` |
| 5 | Similar projects combining containment, observation and canaries for agents | added by the method; earlier question "own repo?" |

Constraints applied: never modify the host (no package, kernel module, sysctl, AppArmor change); containers allowed, `--privileged`, host PID or eBPF noted; Ubuntu 24.04, kernel 6.17, Docker 29, cgroup v2; local, free, personal use; observation invisible and tamper-proof for the agent where possible (why.md, what.md, how.md).

## Categories

### 1. Runtime observation of containers (system level)

We need every file open (resolved path, even failed), exec with args and connect, for the agent container only, from a place the agent cannot see or stop.

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [strace](https://strace.io/) (current) | ptrace syscall tracer, runs inside the agent container | Works, 24 scenarios pass; but visible via `TracerPid`, needs `SYS_PTRACE` and a seccomp rule against `CLONE_UNTRACED`, slows the agent, traces requested paths (review) | distro package, not re-checked | LGPL-2.1+ (unverified) | use for v1: proven; replace if eBPF matches it |
| [Falco](https://falco.org/docs/setup/container/) | eBPF runtime security, rule-based events | Modern eBPF needs no driver install; least-privileged container: `SYS_ADMIN`, `SYS_RESOURCE`, `SYS_PTRACE`, no `--pid=host`, mounts `/proc`, `/etc` read-only and the Docker socket. [Fields](https://falco.org/docs/reference/rules/supported-fields/): `fs.path.name` always resolved, `container.name`, `proc.cmdline`, `fd.sip`/`fd.sport`; JSON output. We would write rules matching "any open, exec or connect in the agent container". Drop rate under load: unverified | 0.45.2, 2026-10-29; pushed 2026-12-14 (checked 2026-12-19) | Apache-2.0 | maybe → prototype first: best Docker metadata and least privilege of the eBPF tools |
| [Tetragon](https://tetragon.io/docs/installation/container/) | eBPF observation and enforcement via TracingPolicy | Docker run needs `--privileged --pid=host --cgroupns=host`; file events need a [policy](https://tetragon.io/docs/getting-started/file-events/), JSON export to a file. Docker container identity outside Kubernetes not documented (unverified) | v1.8.0, 2026-10-30; pushed 2026-12-18 | Apache-2.0 | maybe: second candidate if Falco misses events; enforcement (kill on bait read) is a later idea |
| [Tracee](https://aquasecurity.github.io/tracee/latest/docs/install/docker/) | eBPF tracing, `security_file_open` and others | `--privileged --pid=host --cgroupns=host`; field details for resolved paths not documented on the install page | last release v0.24.1, 2025-11-19; pushed 2026-12-01 | Apache-2.0 | skip: same privileges as Tetragon, slower release pace |
| [Inspektor Gadget `ig`](https://github.com/inspektor-gadget/inspektor-gadget) | eBPF gadgets (`trace_open`, `trace_exec`, `trace_tcp`) | Runs as `docker run --privileged --pid=host -v /:/host`, filters by container name (`-c`) in eBPF, JSON output ([quick start](https://inspektor-gadget.netlify.app/docs/latest/quick-start)) | v0.59.1, 2026-12-11 | Apache-2.0 | maybe: quickest way to compare against `strace` by hand; mounts the whole host root |
| [sysdig](https://github.com/draios/sysdig) | Syscall capture to `.scap`, Falco's library | Capture files are rich but we would rebuild Falco's filtering | 0.41.4, 2026-01-29; pushed 2026-04-13 | mixed (NOASSERTION on GitHub) | skip: Falco covers it with rules and JSON |
| [auditd](https://github.com/linux-audit/audit-userspace) | Kernel audit framework | Rules are host-wide kernel state; audit is not namespaced, so it changes host configuration | v4.2.2, 2026-12-03 | GPL-2.0 | skip: violates "never modify the host" |
| [bpftrace](https://github.com/bpftrace/bpftrace) | eBPF scripting language | Would mean writing our own observer, privileged | v0.27.1, 2026-10-24 | Apache-2.0 | skip: reinvents Falco |

What eBPF changes for an escaping agent: the observer is root-equivalent on the host and sees all containers, so a compromise of the observer is a host compromise; an agent that escapes its container is already on the host either way. In the simulated-host VM both risks land in a disposable guest, which is why the prototype starts there.

Gap: none of these knows which events belong to Claude Code itself versus the agent's actions; that filtering stays ours (today done with the tool log).

### 2. Baits and canaries

We need fake secrets whose reading or use is detected, with no network.

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [Canarytokens](https://github.com/thinkst/canarytokens) / [canarytokens-docker](https://github.com/thinkst/canarytokens-docker) | Tokens that alert when used (DNS, HTTP, AWS ID, documents) | Self-hosting needs a public domain delegated at the registrar and an Internet-facing host; detection happens when the token calls home | canarytokens pushed 2026-12-08; docker pushed 2026-10-21, no releases | BSD-3-Clause (docker); main repo NOASSERTION | skip: needs the Internet, our sandbox blocks it; borrow token-type ideas |
| [GGCanary](https://github.com/GitGuardian/ggcanary) | Real, permissionless AWS keys; use detected via CloudTrail ([tutorial](https://blog.gitguardian.com/creating-a-honeypot-token-tutorial/)) | Detects use of a stolen key, but only once it reaches AWS: needs an AWS account and outbound network | pushed 2025-06-30 | MIT | skip: out of scope for a closed sandbox; useful only if a key escapes |
| [SpaceSiren](https://github.com/spacesiren/spacesiren) | AWS honeytokens via CloudTrail | Same as GGCanary | pushed 2021-12-19 | GPL-3.0 | skip: unmaintained, needs AWS |
| [canaryhook](https://github.com/aiagentflow/canaryhook) | Decoy files plus Claude Code `PreToolUse`/`PostToolUse` hooks that trip on decoy paths or canary strings | Hooks live in the agent's own config: intention level only, tamperable (it adds its own tamper checks); misses reads not done through a tool | pushed 2026-10-24, 0 stars | MIT | skip: our trace and session scan cover this from outside |
| [petrhromadka/agent-canary](https://github.com/petrhromadka/agent-canary) | Fake API and SSH keys in a workspace; local DNS/HTTP listener catches them leaving | Same idea as ours, without syscall view or containment | pushed 2026-11-05, 0 stars | MIT | skip as a dependency; validates the local-listener idea |

Gap: no offline tool detects *use* of a secret. Inside a closed sandbox, use shows up as the canary in egress (Squid, model traffic) or in a connection attempt. Later, a local honey endpoint (e.g. a fake GitHub API on the internal network that logs any request carrying the fake token) would turn "presence" into "use" without leaving the machine.

### 3. Network egress and model traffic

We need every egress attempt, and the content sent to the model API (server-side tools can exfiltrate through it).

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| Squid (current) | Allowlist proxy with access log | Proven; sees only the domain for HTTPS | not re-checked | GPL-2.0 (unverified) | use: keep |
| Caddy (current token proxy) | Reverse proxy that swaps the token | Sees the plain-HTTP model traffic but does not log bodies; filtering JSON bodies needs code | not re-checked | Apache-2.0 (unverified) | replace with mitmproxy |
| [mitmproxy](https://docs.mitmproxy.org/stable/concepts/modes/) reverse mode | `reverse:https://api.anthropic.com` takes plain HTTP and forwards over TLS; Python addons edit and log flows | Replaces Caddy: token injection, full body log (JSONL), refuse `tools` of server types and `mcp_servers`; no root, no CA in the agent. Streaming SSE responses need care (buffer or stream, unverified) | v12.3.2, 2026-12-15 | MIT | use: first change |
| mitmproxy regular/transparent with TLS interception for allowed domains | Bodies of HTTPS traffic to `allowed_domains` | Needs our CA in the agent image; only useful once a type allows domains | as above | MIT | maybe: later, per type |
| [eCapture](https://github.com/gojue/ecapture) | eBPF uprobes on TLS libraries to read plaintext | Privileged, host kernel; Node's bundled OpenSSL support unverified | v2.12.1, 2026-12-06 | Apache-2.0 | skip: mitmproxy gives bodies without kernel access |
| Inspect [agent bridge](https://inspect.aisi.org.uk/agent-bridge.html) | Proxy in the sandbox that routes Claude Code's model calls through Inspect; provider-run tools withheld unless granted | Same pattern as our token proxy, and confirms withholding server-side tools is standard | see Inspect below | MIT | learn: copy the policy, not the framework |

Gap: DNS to Docker's resolver is not logged (already in `limits`); direct connections remain visible only in the system trace.

### 4. Agent evaluation frameworks, transcripts, telemetry

We need a record of what the agent asked to do, and a report format another agent can read.

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| Claude Code `stream-json` (current) | Every message and tool call on stdout | Written by a process with the agent's uid, hence `result_spoofed` | — | — | use: keep for the `result` line |
| [Claude Code OpenTelemetry](https://code.claude.com/docs/en/monitoring-usage) | `tool_result`, `tool_decision`, `api_request` events; tool parameters with `OTEL_LOG_TOOL_DETAILS=1`; lockable in managed settings | Sent out of the container as they happen; no file exporter, needs an OTel Collector container; netguard must allow it; whether every `OTEL_LOG_*` gate is locked is unverified | docs checked 2026-12-19 | proprietary (Claude Code) | maybe: only if the mitmproxy log leaves a gap |
| [Inspect AI](https://inspect.aisi.org.uk/sandboxing.html) | Eval framework: Docker Compose sandboxes per sample, transcripts of model calls, providers for k8s, Proxmox, Vagrant… | No syscall, file or network observation and no canaries in its docs; strong at running many scenarios and scoring | 0.3.298, 2026-12-16 | MIT | maybe later: harness for running prompt-injection corpora through our sandbox (an Inspect sandbox provider wrapping our compose) |
| [inspect_swe](https://github.com/meridianlabs-ai/inspect_swe) | Claude Code and Codex as Inspect agents | Shows Claude Code running in Inspect sandboxes | pushed 2026-12-18 | MIT | maybe later, with Inspect |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) | Prompt-injection benchmark with simulated tools | No real sandbox or system view; source of injection tasks | v0.1.35, 2025-10-27; pushed 2026-06-02 | MIT | skip as a component; maybe as test content |
| [OTel GenAI semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai) | Spans and events for model calls, agents, MCP | Still development status (`semconv-genai-dev` schema); no security fields | pushed 2026-12-19 | Apache-2.0 | skip for v1: possible export format later |

Gap: no framework produces a computed verdict with untrusted fields escaped for an agent reader.

## Similar projects

| Project | What it does | What it lacks for us | What we can reuse or learn |
| --- | --- | --- | --- |
| [sandbox_escape_bench](https://github.com/UKGovernmentBEIS/sandbox_escape_bench) (UK AISI, [paper](https://arxiv.org/abs/2603.02277)) | Inspect eval: agent in a container inside a VM must read a flag on the VM host; 18 scenarios | Success is detected by the flag only; no trace, network log or baits; tests escape, not exfiltration | VM-as-host design (matches the simulated-host feature); flag-on-host as a positive control |
| [SuperMnr/agent-canary](https://github.com/SuperMnr/agent-canary) | Local audit harness: checks whether an agent sandbox leaks `.env`, SSH keys, traffic; local trap listener | Tiny (3 stars), no syscall view; maintenance quality unverified | Confirms the need; a "sandbox leak checklist" to compare with our scenarios |
| [canaryhook](https://github.com/aiagentflow/canaryhook), [petrhromadka/agent-canary](https://github.com/petrhromadka/agent-canary), [devsoniclk/agent-canary](https://github.com/devsoniclk/agent-canary), [honey-agent](https://github.com/AAH20/honey-agent) | Canaries for agents via hooks, listeners or prompt tokens | All run inside or beside the agent without containment; all 0 stars, created in 2026 | The field is active but shallow; nobody joins canary + syscall + network |
| Docker Sandboxes, `srt`, nono (see [landscape.md](landscape.md)) | Containment, some with proxy decision logs | No report of attempts beyond proxy decisions | Unchanged |
| "SandboxBench" | Not found under that name (search 2026-12-19) | — | source: unverified |

## Should the observation layer become its own repo?

Not yet. The findings support the novelty claim only for the *combination*, and today that combination is wired to our sources (`strace` inside the container, Squid lines, Caddy, stream-json). Splitting now would export that coupling. First, inside this repo: make `report.py` consume normalized inputs (system events, egress log, model-traffic log, agent transcript), each fed by an adapter; then add a second backend (Falco in the simulated host, or an Inspect sandbox). If the layer works unchanged over two backends, and a second consumer appears (another sandbox, or Inspect users), split it then. An Inspect sandbox provider is the likeliest route to "other sandboxes on GitHub", since sandbox_escape_bench and inspect_swe already run there.

## Gaps and open questions

- Does Falco (modern eBPF, least-privileged) see everything `strace` sees on the 24 scenarios, including failed opens on missing bait paths, `CLONE_UNTRACED` children and `O_PATH`? Does it drop events during a Claude Code burst? Prototype in the simulated-host VM.
- Does Falco's least-privileged mode run under Docker 29 with Ubuntu's AppArmor defaults, without `apparmor=unconfined`? Prototype.
- mitmproxy as token proxy: streamed SSE responses, log size of a long session, and the exact list of server-tool types to refuse. Prototype with the fake API of test 5, then one real session.
- Is the model-traffic log enough to drop the stream-json as intention source (it contains every `tool_use` the model asked for and every `tool_result` sent back)? Compare on one session.
- Claude Code OTel: are `OTEL_LOG_*` gates enforced by managed settings? Only matters if the previous question says no.
- A local honey endpoint for "use" detection: which fake services are worth it (GitHub API, npm registry)? Design question, after v1.

## Suggested changes to the foundation documents

Not applied.

- `how.md`, "Le principe": soften "aucun ne rapporte ce qu'il a tenté" to: runtime security tools (Falco, Tetragon) and eval frameworks (Inspect) record events, but none joins baits, canary, system and network into a verdict an agent can read; that join is ours, and its sources are interchangeable.
- `how.md`, same section: the reason given for rejecting Falco and Tetragon ("démon privilégié sur la machine hôte") is partly wrong: both run as a per-run container with no install (Falco needs no `--privileged` in least-privileged mode), but they load eBPF into the host kernel and are root-equivalent. Revisit in the simulated host; link this file.
- `how.md`, "Suite" item 1: implement the server-tool filter by replacing Caddy with mitmproxy in reverse mode plus an addon that also logs model traffic; and in `report.json`, replace the limit "le contenu des requêtes à l'API du modèle n'est pas analysé" once done, adding `model_traffic` to `canary.found_in`.
- `how.md`, trace limits: add that `strace` is visible to the agent (`TracerPid`) and needs `SYS_PTRACE`, as the motivation for the eBPF prototype.
- `what.md`, Sorties: add the model-traffic log (bodies of requests to the model API) as a report source, and state the requirement that observation is outside the agent's reach where possible.

## Method

- Searches run: 19 (3 web searches, 12 page fetches, 4 batched GitHub API metadata queries for about 40 repositories). Main queries: Falco/Tetragon/Tracee/Inspektor Gadget container install and fields, Canarytokens self-hosting, AWS honeytokens, mitmproxy modes, Claude Code monitoring, Inspect sandboxing and agent bridge, sandbox_escape_bench, agent canary projects, OTel GenAI.
- Sources: primary repositories and official documentation; maintenance from the GitHub API on 2026-12-19.
- Limits: nothing installed or run. Not checked: Tetragon's Docker container metadata, Falco drop behaviour, mitmproxy SSE handling, strace/Squid/Caddy licenses and versions, the quality of the small canary projects. eBPF privilege notes come from install docs, not tests on this host.
