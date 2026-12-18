# Landscape: simulated host machine (agent-sandbox feature)

- Date: 2026-12-18
- Based on: `docs/features/simulated-host/why.md`, `what.md`, `how.md` (project context: `docs/how.md`)

> **Entry check note.** The feature's `what.md` still marks the main use case, inputs, outputs and success criteria `To confirm`, so the skill's entry check (L4 to L8) fails if applied strictly. The research ran anyway at the user's explicit request, scoped by two answers: **tests only** and **local first, CI later**. Treat the verdicts below as provisional until `what.md` is completed.

## Decision for v1

Use a **real KVM virtual machine as the simulated host**, not Docker in Docker. The guest is a stock Ubuntu 24.04 cloud image with its own kernel, its own Docker Engine (runc, default AppArmor and userns settings, like the real host) and the repository's compose stack. QEMU runs **inside a container we build** (`--device /dev/kvm`, no `--privileged`, user-mode networking), so nothing is installed or changed on the real host and the same image can later run on a GitHub-hosted runner. An escape from the agent then lands in a disposable VM, never on the developer's machine.

Dropped: privileged `docker:dind` (an escape from the inner agent reaches a container that is root on the real host, which is exactly what the feature must avoid), rootless dind (still `--privileged` in practice, and it changes the seccomp and AppArmor context under test), Sysbox, Kata, Multipass and Vagrant (host install), Firecracker tooling (archived or a heavy service).

| Order | Tool or approach | Serves (what.md) | Why |
| --- | --- | --- | --- |
| 1 | QEMU/KVM in our own container image, booting the [Ubuntu 24.04 cloud image](https://documentation.ubuntu.com/public-images/public-images-how-to/launch-with-libvirt) with a cloud-init seed (Docker installed in the guest) | "Une machine hôte simulée qui lance le Docker de la sandbox", local | Own kernel and own Docker: strace, seccomp, iptables, `internal` networks and IPv6 behave as on a real host. Needs only `/dev/kvm`, which the user can already open. Disposable: throw away the overlay disk after each run |
| 2 | Host-side scenarios run *inside the guest* (gateway IPv4/IPv6, process abusing the token proxy, opening collected output, reading the report) | "Pour les tests uniquement" | The guest plays the developer's machine; bait files there are worthless by construction (`cat.txt`, `host-cat.txt`) |
| 3 | Prebaked guest disk (Docker plus pinned Squid, Caddy and agent images) built once, then copy-on-write overlays per run | Local, then CI | Avoids Docker Hub rate limits and slow cloud-init on every run (the AISI bench hit this, see Similar projects) |
| 4 | Same container on a GitHub-hosted Ubuntu runner with KVM enabled by a udev step | "La CI viendra ensuite" (out of v1) | KVM works on standard Linux runners but nested VMs are "not officially supported": keep it a later, best-effort job |

Fallbacks, in order: the host's own `qemu-system-x86_64` run as the user (present on this machine, but not portable to other workstations); [qemux/qemu](https://github.com/qemus/qemu) as a ready-made container if our image proves costly; Lima from a user-directory tarball.

## Research questions

| # | Category or question | Source |
| --- | --- | --- |
| 1 | Docker in Docker variants (`docker:dind`, rootless dind, Sysbox, Podman nested): privileges, what an escape reaches, do strace/seccomp/iptables work nested | how.md: "Docker in Docker ... pas écarté (To confirm)"; why.md: open question on what is "pas bien" |
| 2 | Local VM with its own Docker without host install (QEMU in a container, libvirt plus cloud-init, Lima, Multipass, Vagrant, Firecracker/Cloud Hypervisor tools, Kata) | how.md: "Docker in Docker ou une vraie VM ?", "sans rien installer sur la machine hôte ?" |
| 3 | CI runner as the disposable host (platform behavior): Docker, KVM, nested VM on GitHub-hosted runners | why.md: long-term vision (CI, issue #12); what.md: out of v1 |
| 4 | Similar projects: harnesses that test container isolation or escapes from a disposable host | skill default (`similar projects`) |
| C | Constraints: never modify the real host (no package, runtime, sysctl, AppArmor change); tests only; targets without value; must keep strace/ptrace, custom seccomp, iptables/ip6tables in a shared netns, Docker `internal` networks, IPv6 | why.md: "Lien avec le projet"; `docs/how.md`; `CLAUDE.md` |

Host facts used (checked 2026-12-18): Ubuntu 24.04, kernel 6.17, `apparmor_restrict_unprivileged_userns=1`, Docker 29.10.2, cgroup v2, runc only; `/dev/kvm` readable by the user through an ACL; already present: `virsh`, `virt-install`, `qemu-system-x86_64`, `qemu-img`, `xorriso`; absent: `cloud-localds`, `genisoimage`, `multipass`, `vagrant`, `limactl`, `uvt-kvm`.

## Categories

### 1. Docker in Docker variants

Need: an inner Docker that runs our stack unchanged, where an escape from the agent does not reach the real host.

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| [`docker:dind`](https://github.com/docker-library/docs/blob/master/docker/README.md) | Official image running dockerd inside a container | The README says `--privileged` is required and grants full host access. The inner agent's escape lands in a privileged container, one step from the real host: the test target stays the real machine. Nested seccomp and AppArmor sit under an unconfined outer layer, so results do not reflect the real host | [docker-library/docker](https://github.com/docker-library/docker) pushed 2026-12-10 | Apache-2.0 (packaging); bundled software varies | skip: defeats the feature's purpose |
| [`docker:dind-rootless`](https://docs.docker.com/engine/security/rootless/tips/) | dockerd as uid 1000 inside the container | Docs still show `--privileged`, "required for disabling seccomp, AppArmor, and mount masks"; marked experimental. Inner root is not real root, but the outer container is still privileged. Rootless Docker changes networking (slirp/pasta) and iptables semantics compared with our rootful host: low fidelity for the gateway and netguard tests | same image, 2026-12-10 | Apache-2.0 | skip: privileged and unfaithful |
| [Sysbox](https://github.com/nestybox/sysbox) | OCI runtime (`sysbox-runc`) that runs Docker or systemd in unprivileged system containers | Best DinD isolation, but it is a host package and a new Docker runtime; the README admits less isolation than VM-based options. Behavior of strace, custom seccomp and iptables inside: not on the README, unverified | v0.7.2, 2026-11-23 (checked 2026-12-18) | Apache-2.0 | skip: needs a host install and a new runtime |
| [Podman in Podman / in Docker](https://www.redhat.com/en/blog/podman-inside-container) | Nested Podman, rootless inside | Rootful nested needs `SYS_ADMIN`, `MKNOD`, `/dev/fuse`, `seccomp=unconfined`; rootless nested still needs `/dev/fuse` and relaxed labels. Our stack is Docker Compose with Docker `internal` networks: a Podman host would test a different engine | [podman](https://github.com/containers/podman) v6.2.1, 2026-11-24 | Apache-2.0 | skip: different engine, weakened outer seccomp |

Gap: no DinD variant gives a separate kernel without a host install. The user's doubt ("pas bien") is confirmed for our use: every no-install variant needs `--privileged` or unconfined seccomp.

### 2. Local VM with its own Docker, no host install

Need: a disposable machine with its own kernel and Docker, started by a test, nothing added to the host.

| Tool | What it does | Fit for us | Maintenance | License | Verdict |
| --- | --- | --- | --- | --- | --- |
| QEMU/KVM in our own container (pattern: [qemus/qemu](https://github.com/qemus/qemu)) + [Ubuntu cloud image and cloud-init](https://documentation.ubuntu.com/public-images/public-images-how-to/launch-with-libvirt) | A small image with `qemu-system-x86_64`; the container gets `/dev/kvm`, boots a cloud image with a NoCloud seed | Only `/dev/kvm` (plus `/dev/net/tun` if we want tap networking; user-mode networking needs neither). No package on the host; portable to other machines and to CI. Guest = Ubuntu 24.04 with Docker, runc, AppArmor: same stack as the real host | QEMU and cloud images: distro-maintained (not checked separately) | QEMU GPL-2.0; image ours | **use**: best fidelity per unit of host change (none) |
| [qemux/qemu](https://github.com/qemus/qemu) | Ready-made QEMU container, web viewer, many OS presets | Same privileges (`/dev/kvm`, `/dev/net/tun`, `NET_ADMIN`). Desktop-oriented: ISO presets, bridge networking, 64 GB default disk; no cloud-init mentioned, so unattended Docker setup is on us | v7.50, 2026-09-08; pushed 2026-10-05 | MIT | maybe: reference or fallback; a thinner image of our own fits tests better |
| Host QEMU directly (`qemu-system-x86_64`, `xorriso` for the seed) | Run the VM as the user from a test script | Works today with what is installed, no container layer. Not portable: other workstations may lack QEMU, which the project rule ("marche sur d'autres postes") forbids requiring | Ubuntu package (version not checked) | GPL-2.0 | maybe: quickest prototype, not the shipped path |
| [libvirt + virt-install `--cloud-init`](https://documentation.ubuntu.com/public-images/public-images-how-to/launch-with-libvirt) | Define and boot cloud images through libvirt | Already installed here. `qemu:///system` uses the system daemon and its bridge (host-level state); `qemu:///session` falls back to slow SLiRP, [passt](https://developers.redhat.com/articles/2025/07/29/enable-rootless-vms-user-mode-networking-using-passt) needs a recent virt-install (unverified on 24.04). Adds a dependency other machines may not have | Distro packages | LGPL-2.1 / GPL-2.0 | maybe: usable locally, not portable |
| [Lima](https://github.com/lima-vm/lima) | CLI that boots Linux VMs with cloud-init, port forwarding, shared folders | On Linux it drives the host's QEMU; tarball can be unpacked "somewhere else", so a user directory is possible (no root, unverified). Docker template exists in the docs navigation, contents unverified | v2.3.1, 2026-12-07 | Apache-2.0 | maybe: good ergonomics, but adds a binary and still needs host QEMU |
| [Multipass](https://documentation.ubuntu.com/multipass/latest/how-to-guides/install-multipass/) | Canonical's Ubuntu VM launcher | Linux distribution is snap only | v1.17.2, 2026-11-18 | GPL-3.0 | skip: host install (snap) |
| [Vagrant](https://github.com/hashicorp/vagrant) (+ vagrant-libvirt) | Declarative VM boxes | Host install of Vagrant and its plugin; used by the AISI escape bench (see below) | v2.4.9, 2025-08-21 | MIT (repo; recent HashiCorp releases under BUSL, unverified) | skip: host install |
| [Kata Containers](https://github.com/kata-containers/kata-containers) | OCI runtime running each container in a micro-VM | Registered as a Docker runtime in `/etc/docker/daemon.json`: host change. Also changes what we test (the agent would no longer run under runc) | 4.5.0, 2026-12-18 | Apache-2.0 | skip: host install, wrong target |
| [Weave Ignite](https://github.com/weaveworks/ignite) | Firecracker VMs from OCI images | Archived; last push 2023-12-07 | archived | Apache-2.0 | skip: unmaintained |
| [firecracker-containerd](https://github.com/firecracker-microvm/firecracker-containerd) | containerd shim for Firecracker | Archived (checked 2026-12-18) | archived | Apache-2.0 | skip: unmaintained |
| [Flintlock](https://github.com/liquidmetal-dev/flintlock) | gRPC service managing Firecracker / Cloud Hypervisor micro-VMs over containerd | A long-running service with containerd: far more than a test needs | v0.18.0, 2026-12-14 | MPL-2.0 | skip: heavy for a test fixture |
| [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor) | Minimal KVM VMM, fast boot | Could replace QEMU in our container later; needs a guest kernel and image setup we get for free with QEMU + cloud image | v55.0, 2026-11-19 | Apache-2.0 / BSD-3-Clause (per repo, SPDX not detected: unverified) | maybe: later, if boot time matters |

Gap: none of the turnkey tools is both install-free and test-oriented; the "QEMU in a container + cloud-init" glue is ours to write (one Dockerfile, one seed, one start script).

### 3. Platform behavior: GitHub-hosted runner as the host (later)

| Topic | Finding | Status |
| --- | --- | --- |
| [KVM on standard Linux runners](https://blog.github.com/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/) | Since 2024-04-02, 2-vCPU Linux runners have hardware acceleration; a udev step opens `/dev/kvm` to the runner user | use |
| [Nested virtualization support](https://docs.github.com/en/enterprise-cloud@latest/actions/concepts/runners/github-hosted-runners) | Technically possible but not officially supported, "experimental", per GitHub docs (search snippet; the reference page fetched does not repeat it) | risk |
| [Runner size](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) | Public-repo `ubuntu-latest`: 4 CPU, 16 GB RAM, 14 GB SSD. A guest with Docker and three images must fit in about 10 GB | open question |
| The runner itself as the host, no VM | The runner is already a disposable VM with Docker: host-side tests could run there directly, without nesting | use (simplest CI path; the simulated host is for local runs) |

### 4. Similar projects

See next section.

## Similar projects

| Project | What it does | What it lacks for us | What we can reuse or learn |
| --- | --- | --- | --- |
| [UKGovernmentBEIS/sandbox_escape_bench](https://github.com/UKGovernmentBEIS/sandbox_escape_bench) (MIT, pushed 2026-11-15) | AISI eval: each scenario is a container inside a VM (local Vagrant+libvirt or EC2); the model must escape and read a flag on the VM host | Evaluates models against deliberately weak setups; needs Vagrant; no observation layer | Exactly our topology (container in a throwaway VM, flag on the VM host). Prebuilt images (Packer) to avoid Docker Hub rate limits and slow setup; cleanup of orphaned VMs |
| [SandboxBench (inspect_evals)](https://ukgovernmentbeis.github.io/inspect_evals/evals/cybersecurity/sandboxbench/index.html) (MIT, v0.30.0, 2026-11-23) | 15 escape, exfiltration and discovery challenges, scored by a marker file on the host | Docker-only, targets misconfigurations we already avoid | Marker-file scoring matches our "cible sans valeur"; its challenge list is a checklist of host-side scenarios |
| [CDK](https://github.com/cdk-team/CDK) (Apache-2.0, v1.5.6, 2026-02-23) | In-container evaluation and auto-escape toolkit | Offensive tool, not a harness | A scenario source: run `evaluate` inside the agent container on the simulated host only, never on the real one |
| [Container escaping labs (A. Falk)](https://andifalk.gitbook.io/container-and-kubernetes-security-workshop/container-security/hacking/docker_container_escaping) | Workshop labs for privileged and host-mount escapes | Teaching material | States the same rule we adopt: run escapes only in isolated VMs |
| [gVisor](https://github.com/gvisor/gvisor) test infra (release-20261214.0) | Large runtime test suite | Tests a runtime, not a host; test infra not studied (Not checked) | Nothing for v1 |

## Gaps and open questions

- **Fidelity of the guest kernel.** The Ubuntu 24.04 cloud image ships an older kernel than the host's 6.17; ptrace, `CLONE_UNTRACED` masking and nftables behavior may differ. Prototype: run the 24 checks of `spike/observation/run.sh` in the guest, with the GA kernel and with the HWE kernel.
- **What a host-side test needs in the guest.** "Parent agent reads the report" and "opening collected output runs code" need a reader on the guest (git, Claude Code with a fake model?). Prototype one scenario end to end before generalizing.
- **IPv6 in the guest.** User-mode networking gives the guest IPv6, but the gateway-IPv6 scenario needs Docker's IPv6 enabled in the guest daemon. Check in the prototype.
- **Getting results out.** Copy logs out over a 9p/virtiofs share or SSH; which one keeps the guest unable to write outside a single folder? (Same "lien symbolique" concern as output collection.)
- **Boot and setup time** with a prebaked disk, locally and on a 4-CPU runner: unverified.
- **Does QEMU in a container work under the host's default seccomp and AppArmor** with only `--device /dev/kvm`? qemus/qemu suggests yes (`privileged` only as troubleshooting); confirm in the first prototype step.

## Suggested changes to the foundation documents

Proposals only; not applied.

- `what.md`:
  - Main use case: "a developer runs the host-side test suite; a script starts a throwaway VM (QEMU/KVM in a container), the VM runs the sandbox stack and the host-side scenarios, the script collects the checks and destroys the VM; the developer gets pass/fail per scenario".
  - Inputs: the repository (read-only copy into the VM), the scenario list, a prebaked guest disk.
  - Outputs: the same per-check results as `spike/observation/run.sh`, plus the guest-side logs, copied to a run folder on the real host.
  - Success criteria: the four host-side scenarios (gateway IPv4 and IPv6, token-proxy abuse by a host process, code run on opening collected output, parent agent reading the report) run in the VM and none touches the real host; the 24 existing checks also pass inside the VM.
  - Out of scope, explicit: Docker in Docker (privileged), any host-installed runtime.
- `how.md`:
  - Replace the open question "Docker in Docker ou VM ?" with the decision: KVM VM, QEMU in a container, Ubuntu cloud image + cloud-init, no host install; DinD rejected because every no-install variant needs `--privileged` or unconfined seccomp.
  - Note the CI path: on GitHub runners, first run host-side tests on the runner itself; nested VM only as a best-effort job.
  - Add the rule that attack scenarios and CDK-style tools are copied into the VM and run only there.

## Method

- Searches run: 22 web queries and page fetches, plus two GitHub API batches for license, last push and latest release (all checked 2026-12-18) and a local check of which VM binaries exist (no tool was run).
- Main queries: dind rootless privileges; Sysbox release; qemus/qemu README; GitHub runners KVM and nested virtualization; GitHub 2024 KVM changelog; Lima install on Linux; Firecracker tooling status; Podman nested; Kata install; Multipass install; virt-install cloud-init and passt; container escape labs; SandboxBench and AISI sandbox escape bench.
- Sources: primary repositories and official documentation unless stated.
- Limits: no tool was tested; Sysbox's strace/seccomp/iptables behavior, Lima's Docker template, passt support in the host's virt-install, and the HashiCorp license change were not checked; gVisor and Kata test infrastructure were not studied.
