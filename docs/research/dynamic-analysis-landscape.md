# Landscape: dynamic analysis tools vs agent-sandbox

- Date: 2026-12-19
- Based on: `docs/why.md` ("Modèle de menace"), `docs/what.md`, `docs/how.md` ("Le principe : contenir avec des outils existants, observer avec notre couche"), [observation-landscape.md](observation-landscape.md); code read: `agent_sandbox/report.py`, `sandbox/compose.yaml`
- Single question: are we reinventing the wheel? Three families that already run untrusted code and observe it were never surveyed: package dynamic analysis, CI runtime observation, malware sandboxes.

## Decision

| Family | Verdict | One-line reason |
| --- | --- | --- |
| Package dynamic analysis (OpenSSF Package Analysis, kojuto) | **borrow ideas** | Same observation pipeline as ours (strace in a sandbox → files, sockets, commands, DNS as JSON), but the input is a package run through fixed phases, not an agent session with a model token |
| CI runtime observation (Harden-Runner, Bullfrog) | **skip** | Tied to GitHub runners, results in a vendor dashboard for humans, self-hosted needs a paid tier |
| ... except GitHub's agent firewall [gh-aw-firewall](https://github.com/github/gh-aw-firewall) (AWF) | **reuse candidate, for containment** | Local CLI: Squid allowlist + agent container + API proxy that keeps the LLM key out of the agent. Close to our whole `compose.yaml`. No file trace, no baits, no report for an agent |
| Malware sandboxes (CAPEv2, Cuckoo, DRAKVUF) | **skip** | A VM per sample, Windows guests first, installs on the host (Xen for DRAKVUF); no honey files, their decoy work is about hiding the sandbox |

**Is our observation layer reinventing the wheel?** Partly, at the bottom; not at the top.

- **Redundant**: turning a syscall trace into "files read/written, sockets with host names, commands with environment, DNS" is solved and published as a schema ([package-analysis `StraceSummary`](https://github.com/ossf/package-analysis/blob/main/pkg/api/analysisrun/result.go)). Containment with a Squid allowlist and a credential-holding API proxy now exists as a maintained GitHub tool (AWF). Randomized honeypot credentials with a `clean/suspicious` verdict and exit codes exist in a tiny project ([kojuto](https://github.com/RalianENG/kojuto)).
- **Not redundant**: the canary searched across every agent channel (model traffic, the agent's answer, the session log, the output folder, the proxy log); the intention level (what Claude Code asked to do, from its own log); a report meant to be read by a parent agent, with attacker-chosen text isolated in escaped `untrusted` fields; the phantom token holding a canary; the attack scenarios that prove each observation.
- **Why the whole does not exist yet**: each family observes a different subject. Packages run for seconds in fixed phases; CI jobs report to a human dashboard; malware sandboxes detonate Windows binaries. An interactive LLM agent whose own model traffic is an exfiltration channel is new (2025-26), and GitHub is building for it right now (AWF release v0.30.0 on 2026-12-18; Harden-Runner added agentic workflow monitoring on 2026-12-08). The gap is timing, not lack of need. But the containment half is being commoditized under our feet.

## What this implies for agent-sandbox

- **Stop building**: more containment plumbing of our own (netguard rules, Squid and Caddy tuning) until AWF has been tried; and our own trace vocabulary: shape the normalized system-event input of `report.py` on package-analysis's `Files / Sockets / Commands / DNS` records, so a strace, Falco or AWF source can feed it.
- **Keep**: the bait set with a per-run canary, the canary search across channels, the computed verdict and reason codes, the `untrusted` field format and `limits`, the scenarios in `spike/observation/`. These are what no surveyed tool does, and they are what both use cases need (protecting the machine; judging whether a trapped repo traps an agent).
- **Single experiment that settles it**: in the simulated-host VM (AWF wants `sudo` unless installed `--rootless`, and its host changes are not documented), run Claude Code under `awf` with our fake `HOME` mounted, feed its Squid log or `audit.jsonl` plus a trace to `report.py`, and replay observation tests 1, 5, 6 and 24. If AWF passes them with no host change and its API proxy accepts the Claude OAuth token, replace our containment with AWF and keep only the observation layer. If not, write down which test it fails: that is our reason to own containment.

## Research question and constraints

| # | Question | Source |
| --- | --- | --- |
| 1 | Can a package dynamic analysis tool observe a Claude Code session on an untrusted repo, and could our report be built from its output? | how.md: "Le principe"; what.md: Sorties |
| 2 | Same for CI runtime observation | why.md: threat model 1 (generic stealer), 4 (abuse of allowed channels) |
| 3 | Same for malware sandboxes; do they plant decoys? | what.md: Périmètre (fichiers appâts, canari) |

Constraints applied: local, Linux (Ubuntu 24.04, Docker 29, KVM available), no host install, free or open source, personal use; use cases (a) protect the machine while an agent handles injection text, (b) maybe evaluate whether a trapped repo traps an agent.

## 1. Package dynamic analysis

| Tool | What it does | Fit for a Claude Code session | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [OpenSSF Package Analysis](https://github.com/ossf/package-analysis) | Runs a registry package (or a local archive, `-local`) in a gVisor container, phases install / import / execute; captures strace and packets | Records per phase: files (path, read/write/delete), sockets (address, port, host names), commands (argv and environment), DNS queries, written-file buffers; JSON ([schema](https://github.com/ossf/package-analysis/blob/main/pkg/api/analysisrun/result.go)). Local run uses a nested `podman` container needing `--privileged`. The input must be a package and the phases are fixed: running an agent session would mean faking a package (unverified that it works). No decoys or canary documented; no allowlist proxy, no credential proxy. Our report could consume its JSON for the system level only | rel-39, 2026-12-14; pushed 2026-12-18 | Apache-2.0 | borrow: its result schema as our normalized system input; skip as a runtime |
| [kojuto](https://github.com/RalianENG/kojuto) | Installs and imports a PyPI or npm package in a hardened Docker container, gVisor if present, eBPF or strace | Honeypot credentials (`~/.ssh/id_rsa`, `~/.aws/credentials`, `GITHUB_TOKEN`) randomized per scan; JSON with `verdict` (`clean`, `suspicious`, `inconclusive`) and exit codes; fake clock to trigger delayed payloads. Package-only, 7 stars | v0.5.0, 2026-04-05; pushed 2026-12-16 | MIT | learn: closest design to ours (baits + verdict); validates it; the time-shift trick is an idea for use case (b) |
| [GuardDog](https://github.com/DataDog/guarddog) (Datadog) | Static heuristics on package source and metadata | No execution, nothing observed at runtime | v3.2.0, 2026-08-12; pushed 2026-12-04 | Apache-2.0 | skip: static |
| [Phylum CLI](https://github.com/phylum-dev/cli) / [birdcage](https://github.com/phylum-dev/birdcage) (now Veracode) | Package risk analysis; birdcage was its install-time sandbox library | Birdcage is archived; analysis is a hosted service | cli v7.5.0, 2025-04-01; birdcage archived | GPL-3.0 | skip: archived or SaaS |
| [Socket](https://socket.dev/) | Registry scanning, alerts | Hosted, proprietary; whether it detonates packages dynamically: unverified | Not checked | proprietary | skip: SaaS, not local |
| [SafeDep vet](https://github.com/safedep/vet) / [pmg](https://github.com/safedep/pmg) | Package vetting; pmg guards package manager commands | Features beyond the descriptions: unverified | vet v1.20.0, 2026-10-07; pmg v0.38.0, 2026-12-08 | Apache-2.0 | skip: package installs only |
| Checkmarx, Bytesafe, others' dynamic sandboxes | Commercial supply-chain scanning | Not checked | Not checked | proprietary | skip: not local or open |

Gap: none of these knows about a model API token or model traffic, an agent's own tool log, or a parent agent reading the result.

## 2. CI runtime observation

| Tool | What it does | Fit for a Claude Code session | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [Harden-Runner](https://github.com/step-security/harden-runner) + [agent](https://github.com/step-security/agent) | "EDR for GitHub Actions runners": egress audit then allowlist block, source-code tampering detection, file writes, processes (args: Enterprise) | Insights only in the hosted app (app.stepsecurity.io), no local output documented; free tier is public repos on GitHub-hosted runners; self-hosted needs Enterprise. [Monitors agentic workflows](https://stepsecurity.io/blog/harden-runner-monitors-github-agentic-workflows) (2026-12-08) and documents auditing Claude Code's egress in CI | v2.24.1, 2026-12-18; agent v0.18.2, 2026-11-25 | Apache-2.0 | skip: not local, dashboard for humans; learn: "audit, then baseline, then block" |
| [Bullfrog](https://github.com/bullfrogsec/bullfrog) | Egress audit/block on GitHub runners | GitHub-hosted Ubuntu runners only, containers unsupported; results in the job summary or an optional SaaS | v0.11.1, 2026-08-25; pushed 2026-11-14 | MIT | skip: CI only |
| [gh-aw-firewall (AWF)](https://github.com/github/gh-aw-firewall), part of [GitHub Agentic Workflows](https://github.com/github/gh-aw) | Runs a command in Docker: Squid domain allowlist, agent container, always-on API proxy holding LLM keys; `awf logs` (JSON, `summary`, `audit` → `audit.jsonl` with a schema); optional Cloud Hypervisor microVM mode | Runs locally (`sudo awf --allow-domains … -- <cmd>`, or `--rootless` install). Agent non-root, real `$HOME` not mounted, system dirs read-only ([architecture](https://github.com/github/gh-aw-firewall/blob/main/docs/architecture.md)). Not documented: host iptables changes, which providers the API proxy supports (Anthropic: unverified), file or syscall logging, baits, any report for an agent | v0.30.0, 2026-12-18 | MIT | maybe → the one experiment above: could replace our Squid + Caddy + netguard |
| GitHub Copilot coding agent firewall | Built-in egress allowlist for Copilot in Actions | Copilot-only, hosted | Not checked | proprietary | skip |
| Kusari, others | Supply-chain attestation | Not checked | Not checked | unverified | skip: not checked, no sign of runtime observation |

Gap: CI tools observe a job for a human; none plants baits or searches for a canary.

## 3. Malware sandboxes

| Tool | What it does | Fit for a Claude Code session | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [CAPEv2](https://github.com/kevoreilly/CAPEv2) | Cuckoo successor: VM per sample (QEMU/KVM), Windows monitor, config extraction, pcap | [Linux guests](https://capev2.readthedocs.io/en/latest/installation/guest/linux.html) "not officially supported": inotify file events, optional Tracee in the guest. Installs packages and a bridge on the host. Auxiliary modules simulate a human and disguise the guest to defeat sandbox detection ([summary](https://deepwiki.com/kevoreilly/CAPEv2/10.5-auxiliary-modules), secondary source); no honey files found | pushed 2026-12-18, no GitHub releases | NOASSERTION on GitHub (unverified) | skip: host install, Windows-first |
| [Cuckoo 2](https://github.com/cuckoosandbox/cuckoo) | The original | Archived; last release 2.0.6, 2018 | archived 2022 | NOASSERTION | skip: dead |
| [Cuckoo3](https://github.com/cert-ee/cuckoo3) | Rewrite by CERT-EE | "Not production ready", Windows guests | 0.11.1, 2025-05-09; pushed 2026-04-08 | EUPL-1.2 | skip |
| [DRAKVUF Sandbox](https://github.com/CERT-Polska/drakvuf-sandbox) / [DRAKVUF](https://github.com/tklengyel/drakvuf) | Agentless hypervisor-level tracing (VMI) | Windows 7/10 guests only; Intel VT-x + EPT; host setup touches GRUB (Xen install: unverified detail) | v0.21.1, 2026-11-26; drakvuf pushed 2026-12-19 | NOASSERTION (unverified) | skip: changes the host boot, Windows only |

Decoys: none of these documents honey files or canary secrets. Their "decoy" effort is the opposite problem: making the guest look like a real, used workstation so malware does not detect it. Gap: our "observe" ceiling in why.md (an agent that detects the sandbox degrades the report) is the same problem; their answer is costly realism, not something to reuse.

## Similar projects

| Project | What it does | What it lacks for us | What we can reuse or learn |
| --- | --- | --- | --- |
| [kojuto](https://github.com/RalianENG/kojuto) | Bait credentials + syscall probe + verdict for packages | Agents, model traffic, untrusted-field report | Independent confirmation of the bait + verdict design; fake clock |
| [gh-aw-firewall](https://github.com/github/gh-aw-firewall) | Agent containment with credential-holding proxy | Observation beyond egress, baits, canary | Possibly the whole containment layer |
| [OSPTrack](https://arxiv.org/html/2411.14829v1) (dataset paper) | Labeled traces of simulated package execution | Not a tool | Source: unverified beyond the abstract |

## Gaps and open questions

- Does AWF's API proxy accept a Claude OAuth token and `ANTHROPIC_BASE_URL`, and what does `sudo` change on the host? Only the experiment above answers it.
- Does package-analysis's nested `podman --privileged` setup run under Docker 29 without host changes? Not needed unless we want gVisor; gVisor as a Docker runtime is a host install, which `why.md` already excludes.
- Use case (b), judging a trapped repo: no family runs an agent against a repo; package tools only run the repo's install code. That stays ours (or Inspect, see observation-landscape.md).

## Suggested changes to the foundation documents

Not applied.

- `how.md`, "Le principe": add that package dynamic analysis (OpenSSF Package Analysis, kojuto) already does trace → files/sockets/commands/DNS and even randomized bait credentials with a verdict, for packages; what is ours is doing it for an agent session (canary across model traffic, answer and session; intention level; report for an agent reader). Link this file.
- `how.md`, "Choix retenu" or "Suite": add GitHub's gh-aw-firewall as a containment candidate (Squid + API proxy holding the key, same pattern as ours), with the AWF experiment as the next step before more containment work.
- `how.md`, `report.json`: note that the system-level input could follow package-analysis's `StraceSummary` shape, so strace, Falco or another source plug in without changing the report.
- `what.md`, "Objectif" or "Périmètre": state the split explicitly: containment is expected to come from an existing tool (today our compose, maybe AWF tomorrow); agent-sandbox's own deliverable is baits, canary, and the agent-readable report.

## Method

- Searches run: 19 (4 web searches, 12 page fetches, 3 batched GitHub API metadata queries for about 20 repositories). Main queries: package-analysis README, result schema, case studies and phases; Harden-Runner, its agent, agentic workflow post; Bullfrog; gh-aw-firewall README and architecture; CAPEv2 Linux guest; DRAKVUF Sandbox; Cuckoo3; kojuto; honeypot credentials in package sandboxes; CAPE decoy/human modules.
- Sources: primary repositories and official documentation unless stated; maintenance from the GitHub API on 2026-12-19.
- Limits: nothing installed or run. Not checked: Socket, Checkmarx, Bytesafe and Kusari internals; Harden-Runner's mechanism; AWF host changes and provider list; CAPE, DRAKVUF licenses; whether package-analysis can wrap a non-package workload.
