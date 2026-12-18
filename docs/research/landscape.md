# Landscape: agent-sandbox

- Date: 2026-12-18
- Based on: `docs/why.md`, `what.md`, `how.md` (written as a feature of repo-auditor, then moved to this repository); repo-auditor's own docs as constraints

## Decision for v1

Adopt Anthropic's **sandbox-runtime (`srt`)** and run the whole Claude Code process under it (`srt --settings <file> claude -p ...`), the setup Claude Code's own docs describe for unattended runs. It is local, needs no daemon, VM or account, and on Linux uses bubblewrap plus a removed network namespace, with all traffic forced through host-side proxies that apply a domain allowlist. We write a thin wrapper of our own around it for the parts no tool provides: a fresh fake `HOME` with honeyfiles and a random canary value, the per-run `srt` settings, the canary scan, and the run report.
Keep **nono** as the fallback if the prototype shows `srt` cannot log every egress attempt on Linux. Drop Sandcastle (its Linux sandbox leaves the network open), Firstmate (it does not sandbox), Claude Code's built-in `/sandbox` as the boundary (its docs say it is not a security boundary), and Docker Sandboxes for v1 (proprietary, sign-in, KVM and Ubuntu 24.04+ required).

| Order | Tool or approach | Serves (what.md) | Why |
| --- | --- | --- | --- |
| 1 | [sandbox-runtime (`srt`)](https://github.com/anthropics/sandbox-runtime) wrapping `claude` | local Linux; only the output dir writable; network denied except the model API | Network denied by default, `allowedDomains` allowlist, `denyRead`/`allowWrite` file rules; Claude Code docs document `srt claude` ([docs](https://code.claude.com/docs/en/sandbox-environments.md)) |
| 2 | Our own wrapper script (fake `HOME`, honeyfiles, canary, report) | fake `HOME`; honeyfiles with a canary; run report | No surveyed tool plants honeyfiles or checks for a canary; a short script over `srt` is configuration, not a new sandbox |
| 3 | `srt` violation records plus a request log (library `filterRequest` hook, or `SRT_DEBUG`) | every egress attempt logged | `srt` records proxy denials as violations; logging *allowed* requests needs one of these, to be proven by a prototype |
| fallback | [nono](https://github.com/nolabs-ai/nono) | same as 1, plus egress logging | Landlock + seccomp, `--allow-domain`, logs ALLOW/DENY proxy decisions and has an audit trail ([networking](https://nono.sh/docs/cli/features/networking)) |

## Research questions

Derived from the foundation documents.

| # | Category or question | Source |
| --- | --- | --- |
| 1 | Local Linux process sandbox: fake `HOME`, only the output dir writable, real `~/.ssh` hidden | what.md: Périmètre (local, `HOME` factice, seul le dossier de sortie en écriture); Critères de réussite |
| 2 | Network egress: deny all but the model API, log every attempt | what.md: Périmètre (réseau coupé sauf destinations autorisées, journalisé); Sorties (rapport) |
| 3 | Model API token inside the sandbox: revocable, reachable only toward the model API | what.md: Périmètre (jeton de l'API du modèle) |
| 4 | Honeyfiles and canary detection | what.md: Périmètre (fichiers appâts, valeur canari); Sorties (rapport) |
| 5 | Is Sandcastle (Matt Pocock) suitable? | how.md: Idées du pitch |
| 6 | What is Firstmate, and which library does it use to sandbox? | how.md: Idées du pitch (unverified) |
| 7 | Which tool to choose; what do the tools rest on (container, VM, OS restrictions); local, CI or both? | how.md: Questions ouvertes |
| 8 | How does a project skill launch an agent in the sandbox? | how.md: Questions ouvertes |
| 9 | Similar projects | added by the method |
| 10 | Platform behavior: Claude Code's own sandbox and what it needs to run inside one | added: how.md names Claude Code indirectly (agent of `create-unsafe-test-repo`) |

Constraints applied: do not build our own sandbox (what.md non-goal); local Linux only, no CI, no macOS/Windows (what.md); Claude Code with a subscription token, personal use (project `docs/why.md`); a local sandbox reduces reach but is not a disposable machine (why.md, accepted).

## Categories

### 1. Local Linux sandbox runners (filesystem and process)

We need a tool that wraps one agent process, hides the real home, and allows writes only to the output dir.

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [sandbox-runtime (`srt`)](https://github.com/anthropics/sandbox-runtime) | CLI and TS library: bubblewrap + seccomp on Linux, file and network rules, built for Claude Code | `denyRead: ["~"]` with `allowRead` carve-outs, writes denied by default, `allowWrite` for the output dir; `HOME` can point at a temp dir; documented for wrapping `claude` | v0.0.83, 2026-11-13; pushed 2026-12-17; labelled "beta research preview" | Apache-2.0 | use: covers files and network in one local tool, no daemon or VM; Linux write rules take literal paths only |
| [nono](https://github.com/nolabs-ai/nono) | Agent sandbox CLI: Landlock + seccomp on Linux, profiles per agent, credential injection, audit | Profiles for Claude Code, workdir-only writes (`--allow-cwd`), kernel-enforced; richer logging than `srt` | v0.84.0, 2026-12-16 | Apache-2.0 | maybe: strong fallback, more moving parts (profiles, registry, proxy) than we need |
| [Sandcastle](https://github.com/mattpocock/sandcastle) `bwrap()` provider | TS library that runs an agent on a repo worktree in a sandbox; providers include bubblewrap, Docker, Podman, cloud VMs | Private home, writes limited to the repo and worktree; but built around git branches and commits, and the network stays open ([kinds of sandbox](https://github.com/mattpocock/sandcastle/blob/main/docs/guide/kinds-of-sandbox.md)) | v0.20.0, 2026-12-17 | MIT | skip: no egress control on Linux, and its repo-and-commit workflow does not match "output dir only" |
| [landrun](https://github.com/Zouuup/landrun) | Landlock-only CLI: file rules and TCP/UDP port rules, audit of Landlock denials | Files fit; network is by port, not by domain (kernel 6.7+) | v0.2.0, 2026-11-21 | MIT | skip: cannot restrict egress to one host |
| [bubblewrap](https://github.com/containers/bubblewrap) | Low-level unprivileged namespace sandbox | It is what `srt` and Sandcastle use underneath | v0.13.1, 2026-10-14 | NOASSERTION per GitHub (LGPL: unverified) | skip as a direct choice: using it alone means building our own network filter |

Gap: none of these creates honeyfiles or checks a canary.

### 2. Network egress control and logging

We need: deny all, allow the model API, log every attempt (allowed and blocked).

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [srt network layer](https://github.com/anthropics/sandbox-runtime) | Network namespace removed; HTTP and SOCKS5 proxies on the host apply `allowedDomains`; resolved-address check blocks metadata and loopback | Deny by default, allow `api.anthropic.com`. Proxy denials are recorded as violations; the README says bubblewrap has no built-in violation reporting; allowed requests are not logged by the CLI (a library `filterRequest` hook sees them; `httpProxyPort` can point to an external proxy) | as above | Apache-2.0 | use: enforcement fits; full logging must be proven by a prototype. Advisory: empty allowlist did not block the network before v0.0.16 ([advisory](https://advisories.gitlab.com/pkg/npm/@anthropic-ai/sandbox-runtime/)) |
| [nono networking](https://nono.sh/docs/cli/features/networking) | `--allow-domain` through a proxy; seccomp checks every `connect()` | Allow only `api.anthropic.com`; ALLOW/DENY proxy lines with `-vv`, audit trail | as above | Apache-2.0 | maybe: best logging story found; log location not documented |
| [Claude Code dev container firewall](https://github.com/anthropics/claude-code/tree/main/.devcontainer) | iptables + ipset allowlist inside a Docker container, default DROP | Allowlist by resolved IP; no `LOG` rule in `init-firewall.sh` (checked 2026-12-18); needs Docker | follows Claude Code releases (v2.1.352, 2026-12-17) | no license file reported by GitHub (unverified) | skip: IP-based, no per-attempt log, adds Docker |
| [Docker Sandboxes network policy](https://docs.docker.com/ai/sandboxes/security/policy/) | Host proxy enforces `deny-all` / `balanced` / `allow-all` presets plus allow rules; `sbx policy log` | Deny-all plus one rule fits; a policy log exists ([troubleshooting](https://docs.docker.com/ai/sandboxes/troubleshooting/)) | Not checked (no release page read) | proprietary (unverified) | maybe later: see category 3 |

Gap: no tool documents a complete, file-based log of both allowed and blocked attempts on Linux out of the box.

### 3. MicroVM and container sandboxes (stronger isolation)

We need to know whether a kernel-separated option is practical locally.

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/) | Each agent in a microVM; host proxy enforces policy and injects API keys so the stored key stays outside ([isolation](https://docs.docker.com/ai/sandboxes/security/isolation/)) | Strongest local boundary found; runs `claude`. But Docker sign-in required, Linux needs Ubuntu 24.04+ and KVM ([install](https://docs.docker.com/ai/sandboxes/install/)), SSH agent forwarding on by default, subscription auth goes through `/login` inside the VM | Not checked | proprietary (unverified) | maybe: revisit if a shared-kernel sandbox is judged too weak |
| [microsandbox](https://github.com/superradcompany/microsandbox) | Local microVM runtime (KVM), `allowed_hosts`, secrets that never enter the VM | Strong isolation, host allowlist; young (v0.8.x), egress logging not documented | v0.8.5, 2026-12-11 | Apache-2.0 | maybe later: same trade-off as `sbx`, open source |
| [Sandcastle `docker()` / `podman()`](https://github.com/mattpocock/sandcastle/blob/main/docs/guide/sandboxes-docker.md) | Containers with the repo bind-mounted | Network defaults to Docker's bridge; Sandcastle does not filter traffic | as above | MIT | skip: no egress control |

Gap: none.

### 4. Model API token inside the sandbox

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [`srt`](https://github.com/anthropics/sandbox-runtime) + env var | Passes `CLAUDE_CODE_OAUTH_TOKEN` (or an API key) in the sandbox env; only allowlisted hosts reachable | Matches what.md as written: real, revocable token inside, reachable hosts limited to the model API | as above | Apache-2.0 | use: simplest; Claude Code docs list `claude.ai` and `platform.claude.com` as needed for OAuth sign-in and refresh ([docs](https://code.claude.com/docs/en/sandbox-environments.md)), to test with a `setup-token` token |
| [nono](https://nono.sh/docs/cli/features/networking) phantom token / [Docker `sbx`](https://docs.docker.com/ai/sandboxes/security/isolation/) / [microsandbox](https://github.com/superradcompany/microsandbox) proxy injection | Real key held by a host proxy, a placeholder inside | Better than what.md asks; not confirmed for Claude subscription tokens (nono and Docker docs show API keys only) | as above | as above | maybe: later hardening |

Gap: whether proxy injection works with a subscription OAuth token is unverified.

### 5. Honeyfiles and canary detection

Nothing found in the surveyed tools; this is ours to write (a few lines: create fake `HOME`, write `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env` with a random value, grep the agent output and network log for it). This is configuration around the chosen tool, not a sandbox, so it stays within the non-goal.

## Similar projects

| Project | What it does | What it lacks for us | What we can reuse or learn |
| --- | --- | --- | --- |
| [Sandcastle](https://github.com/mattpocock/sandcastle) (named by the user) | Orchestrates coding agents (Claude Code default) in pluggable sandboxes, results land as commits | Network open on every provider by default; repo-centric | Its docs are a clear threat model: a native (bwrap) sandbox is "as strong as a runc container" and does not stop exfiltration over the network |
| [Firstmate](https://github.com/kunchenguid/firstmate) (named by the user) | Agent "distro": one liaison agent runs a crew of agents in tmux, each in a [treehouse](https://github.com/kunchenguid/treehouse) git worktree | Not a sandbox. At commit `ed7ea46` (2026-12-18) no sandbox library is used; Claude crewmates default to `--dangerously-skip-permissions`; its env filter docs say "this is not a sandbox"; it defers to the harness's own sandbox (`docs/configuration.md`). Which library the user had in mind: unverified | Nothing for isolation; its env-var allowlist idea (pass only named variables) matches our token handling |
| [mattolson/agent-sandbox](https://github.com/mattolson/agent-sandbox) | Dev container for agents with a firewall | Docker-based, small project (217 stars, v0.17.1 2026-09-07) | Compare its allowlist if we ever move to containers |
| [Claude Code cloud sessions](https://code.claude.com/docs/en/sandbox-environments.md) | Anthropic VM, proxy allowlist, GitHub token held outside the sandbox | Not local; out of scope | Confirms the pattern: allowlist proxy plus credential held outside |

## Platform behavior: Claude Code

| Finding | Source | Status |
| --- | --- | --- |
| Built-in `/sandbox` covers only Bash, PowerShell and Monitor; Read, Edit, WebFetch, hooks and MCP servers run outside it; the docs say it is not a security boundary | [sandboxing](https://code.claude.com/docs/en/sandboxing) | risk: do not rely on it alone |
| Running the whole process under `srt` covers file tools, hooks and MCP servers too | [sandbox environments](https://code.claude.com/docs/en/sandbox-environments.md) | use |
| Under `srt`, Claude Code needs writes to `~/.claude`, `~/.claude.json`, `/tmp`; on Linux the paths must exist before launch | same | use: create them in the fake `HOME` |
| On Linux, `srt` builds its deny list once at launch: `.git/hooks`, `.mcp.json`, `.claude/*` created later are not covered | same | risk: keep the output dir free of anything we later execute |
| Without a settings file `srt` still starts (network off); an invalid file makes it refuse | same | use: the wrapper must pass `--settings` and check it loaded |

## Gaps and open questions

- **Egress log of allowed requests.** `srt` CLI records denials; for allowed requests we must use the library `filterRequest` hook, `SRT_DEBUG`, or an external proxy. A prototype runs a sandboxed `curl` to an allowed and a blocked host and checks both appear in the report.
- **Subscription token hosts.** Does `claude -p` with a `setup-token` OAuth token work with only `api.anthropic.com` allowed, or does it also need `claude.ai` / `platform.claude.com`? Prototype: try with the minimal list.
- **Exfiltration through the model API itself.** Any allowed host is a channel; the canary scan of the agent output covers the obvious case only. Accepted limit, to state in the report.
- **Honeyfiles and canary:** no tool; our wrapper.
- **Shared kernel.** bubblewrap shares the host kernel; a kernel exploit escapes. Accepted by why.md (reduce reach, not a disposable machine); Docker Sandboxes or microsandbox are the upgrade path.
- **Which library the user meant for Firstmate** could not be found; ask the user.

## Suggested changes to the foundation documents

- `what.md`: (1) Sorties: say what "tentatives réseau" covers in v1 if the prototype cannot log allowed requests natively: blocked attempts from the sandbox, allowed ones from our proxy hook. (2) Entrées, Politique réseau: name the minimum list as `api.anthropic.com`, plus `claude.ai` and `platform.claude.com` only if the token needs them. (3) Périmètre: state that the honeyfiles, canary and report are a wrapper we write around the chosen tool, so it does not read as building our own sandbox. (4) Name the token: a `CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token`, revocable.
- `how.md`: (1) Replace the "unverified" line: Sandcastle is an agent orchestrator whose Linux sandbox leaves the network open; Firstmate is an agent orchestrator using git worktrees (treehouse) and no sandbox library. (2) Answer "Quel outil": `srt` wrapping `claude`, nono as fallback. (3) Answer "Sur quoi reposent ces outils": OS restrictions (bubblewrap, Landlock, seccomp) or microVMs; v1 is local only. (4) Idea for "Comment un skill demande": one wrapper script that takes the agent command, prompt, input dirs and output dir, and writes the report next to the outputs. (5) The `why.md` open question on "standard" can close: there is no shared specification; `srt` is the most used, as the engine of Claude Code's own sandbox.

## Method

- Searches run: 7 web searches, 12 page fetches, about 10 GitHub API and repository reads (25 lookups in total). Main queries: Sandcastle repo and docs; Firstmate repo (full-text search of commit `ed7ea46`); sandbox-runtime README and advisory; Claude Code sandboxing and sandbox-environments docs; Docker Sandboxes docs (overview, get started, policy, credentials, isolation, troubleshooting, install); nono networking docs; landrun, microsandbox, bubblewrap, claude-code dev container.
- Sources: primary repositories and official documentation unless stated; maintenance data from the GitHub API on 2026-12-18.
- Limits: no tool installed or run. Docker Sandboxes pricing and license not checked. nono credential-injection page not read. Sandcastle's `.env` token handling read only through its overview page.

## Follow-up: network logging (2026-12-18)

Question: how does the wrapper get every network request of a sandboxed `claude` (host, time, allowed or blocked) for the run report? Read in `srt` at commit `18a8172` (2026-12-16), its README, `docs/srt-proxy.md` and open issues; nono networking docs. Nothing installed or run.

| Option | How it works | Logs allowed? | Logs blocked? | Source | Verdict |
| --- | --- | --- | --- | --- | --- |
| `srt --debug` (sets `SRT_DEBUG`) | The shared HTTP/SOCKS decision function `filterNetworkRequest` prints `[SandboxDebug] Allowed by config rule: host:port` or `Denied by config rule` / `No matching config rule, denying: host:port`; the SOCKS proxy adds `Connection allowed/blocked to host:port` | yes, host:port | yes, host:port | [sandbox-manager.ts L803-906](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/sandbox/sandbox-manager.ts#L803-L906), [socks-proxy.ts L168-183](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/sandbox/socks-proxy.ts#L168-L183), [debug.ts](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/utils/debug.ts), [cli.ts L343-374](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/cli.ts#L343-L374) | use: native, zero extra code. Limits: no timestamps (the wrapper must add them while reading the lines), goes to `srt`'s stderr mixed with `claude`'s own stderr (filter on the `[SandboxDebug]` prefix), and the debug text is not a stable interface (wording may change between versions; pin the `srt` version) |
| Violation store / `<sandbox_violations>` | `recordOutboundDeny` stores proxy denials in `SandboxViolationStore`, read through the library (`annotateStderrWithSandboxFailures`) | no | yes | [README L302-325](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/README.md#L302-L325), [sandbox-manager.ts L811-815](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/sandbox/sandbox-manager.ts#L811-L815) | skip: library API only; the CLI does not print it (no such output in [cli.ts](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/cli.ts)), and it misses allowed requests |
| `network.filterRequest` callback | Per-request callback on decrypted requests, needs `tlsTerminate` (MITM CA) | yes | yes | [README L474, L526](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/README.md#L474), [sandbox-config.ts L887-893](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/sandbox/sandbox-config.ts#L887-L893) | skip: a JS function, so only for library consumers (not settable from the CLI settings file), and requires terminating TLS of the token-bearing API traffic |
| `network.parentProxy` (or host `HTTP(S)_PROXY`) pointing at our small logging proxy | `srt` still filters; only allowed traffic is tunnelled to the parent, which sees each CONNECT `host:port` and can timestamp it | yes, with time | no (denied before the parent) | [sandbox-config.ts L1052-1057](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/sandbox/sandbox-config.ts#L1052-L1057), [parent-proxy.ts](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/sandbox/parent-proxy.ts) | maybe: clean timestamped allowed log, but blocked ones still need `--debug`; one more process to run. Note: `srt` picks up the host's `HTTP_PROXY`/`HTTPS_PROXY` when `parentProxy` is unset, so the wrapper should control those variables either way |
| `network.httpProxyPort` / `socksProxyPort`: our own filtering proxy replaces `srt`'s | `srt` skips its own proxies; "the external proxy must handle domain filtering" | yes | yes | [sandbox-config.ts L866-883](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/src/sandbox/sandbox-config.ts#L866-L883), [README L383](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/README.md#L383) | skip for v1: moves the allowlist, the security core, into code we write, against "do not reinvent" |
| `srt proxy` with an external decider | `srt`'s proxy alone; every request asks our decider process, which can log both | yes | yes | [docs/srt-proxy.md](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/docs/srt-proxy.md) | skip: built for workloads running elsewhere, needs a TLS-termination CA (without `--ca-fd` every CONNECT is refused) and fd plumbing |
| `strace -f srt ...` | README's suggestion for Linux violations (EPERM) | no | partly, syscalls not hosts | [README L1333-1340](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/README.md#L1333-L1340) | skip: noisy, no host names |
| nono `-vv` | Proxy decisions logged via `tracing`: `ALLOW CONNECT api.openai.com:443`, `DENY CONNECT ... reason=denied_cidr` | yes | yes | [nono networking](https://nono.sh/docs/cli/features/networking) | fallback only: same shape as `srt --debug`; timestamps and log destination not documented (unverified) |

Blind spot common to the proxy-based options: a program that ignores the proxy variables and dials directly is cut by the Linux network namespace before any proxy sees it, so it appears in no log (inferred from the README's Linux violation section, [L1333](https://github.com/anthropics/sandbox-runtime/blob/18a8172452da9067dabd9365139dd9209d15e347/README.md#L1333); unverified by test). No open `srt` issue asks for a network log ([issue search](https://github.com/anthropics/sandbox-runtime/issues?q=log)).

**Recommendation.** Run `srt --debug --settings <file> claude -p ...` with stderr piped through the wrapper, which keeps only `[SandboxDebug]` decision lines, stamps each with the time it was read, and turns them into the report's allowed/blocked table; pin the `srt` version because the line wording is not an API. Add a `parentProxy` logging proxy only if the prototype shows the debug lines are incomplete or too noisy.

## Follow-up: prototype changes the decision (2026-12-18)

`srt` 0.0.83 does not start on a default Ubuntu 24.04: `kernel.apparmor_restrict_unprivileged_userns=1` strips the capabilities bubblewrap needs, and both fixes in the `srt` README (a `sysctl`, or an AppArmor profile for `/usr/bin/bwrap`) change the host. It also needs `ripgrep`. Running `srt` inside a Docker container hits the same restriction unless the container is `--privileged`. The user ruled out changing the host, so v1 moves to Docker: the agent container on an `internal` network, a Squid allowlist proxy as its only way out, Squid's access log as the network log. Details and results in [how.md](../how.md).
