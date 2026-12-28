# Containarium vs. OpenSandbox

[OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) is an
open-source, Apache-2.0 sandbox platform for AI agents. Both projects are
self-hostable and both serve agent workloads, but they are built around
different units of work. This page explains the difference so you can pick
the right tool. It describes OpenSandbox as of commit
[`b437b312`](https://github.com/opensandbox-group/OpenSandbox/tree/b437b31254c47abe98c890fd176c04481eacbb5a)
(2026-12-23); check the upstream repo for changes.

**tl;dr:** OpenSandbox is an SDK-driven, Kubernetes-first runtime for many
short-lived, per-task sandboxes. Containarium is an SSH-native platform for
persistent, internet-reachable boxes, with an operations and security layer
around them. The two overlap on "give an agent a Linux environment," and
diverge on lifetime, access model and the operating surface around the
environment.

## At a glance

| Axis | OpenSandbox | Containarium |
|---|---|---|
| Primary unit | Ephemeral sandbox created per task through an SDK | Persistent box (system container) with SSH and an optional public hostname |
| Access | REST API, SDKs (Python, Java/Kotlin, TypeScript, C#, Go), `osb` CLI, MCP server | SSH, gRPC/REST API, CLI, two MCP servers (platform and in-box) |
| Isolation | runc by default; gVisor or Kata via a secure-runtime option; Firecracker microVMs in a separate runtime project | Unprivileged LXC system containers by default; QEMU/KVM VM option on the LXC backend |
| Pause / resume | Supported, including memory-preserving pause for the Firecracker and Docker paths | Stop / wake of persistent boxes. Ephemeral `sandbox` verb is cold-start only today |
| Orchestration | Kubernetes controller (CRDs for batch sandboxes, pools, snapshots); Docker for a single host | Own daemon on Incus, sentinel fronting multi-backend pools; Kubernetes backend is experimental |
| Egress control | DNS and nftables sidecar, attached when a sandbox is created with a network policy (deny by default within it); platform deny/allow floors | Per-tenant eBPF egress policy, opt-in |
| Secrets to agents | Credential vault: egress terminates TLS and injects headers, so real keys never enter the sandbox | Secrets API with optional KMS envelope encryption; model gateway keeps provider keys out of the box (opt-in) |
| Tenancy and auth | API key mapped to a Kubernetes namespace (Kubernetes only) | Scoped JWTs with refresh and revocation (revocation needs Postgres), admin RBAC, ownership checks, collaborators |
| Backup / DR | Not documented in the upstream repo as of the commit read | Backup create, restore, verify, prune RPCs and a disaster-recovery runbook |
| Without Kubernetes | Single-host Docker mode | Full feature set on bare-metal or VM hosts, including GPU passthrough and spot-instance recovery |

## Where OpenSandbox is ahead

- **Fast, ephemeral sandboxes.** Per-task sandboxes with warm pools, auto-pause
  with wake-on-access, and microVM isolation are its core design. Our
  ephemeral `sandbox` verb is cold-start only today.
- **Client SDKs.** Language clients for Python, TypeScript, Java and others make
  embedding simple. Containarium exposes an API and CLI but ships no language SDKs.
- **Credential injection at egress.** Injecting credentials into outbound
  HTTPS requests, so keys never reach the sandbox, is a strong pattern. Our
  model gateway covers model providers only.
- **In-sandbox exec API.** Background commands, PTY sessions and file
  search/replace/watch are first-class in its exec API.
- **Community size.** It has a larger contributor base and more external examples.

## Where Containarium is ahead

- **SSH-native access.** The agent or the user connects with plain SSH. No SDK
  or cluster credential is needed to reach a box.
- **Persistent boxes.** Boxes keep their filesystem, users and services across
  restarts, with ZFS-backed snapshots.
- **Operations and recovery.** Backup create, restore, verify and prune are
  part of the API, and disaster recovery is documented.
- **Runs without Kubernetes.** The full feature set runs on a plain Linux host,
  including GPU passthrough and spot-instance recovery. OpenSandbox's
  multi-tenancy and Firecracker paths require Kubernetes; it also documents
  Kata on plain Docker.
- **Auth depth.** Scoped, revocable tokens, RBAC and per-owner authorization,
  rather than a per-namespace API key.
- **Detection and audit.** Opt-in kernel-level detection and file and exec
  policy, WAF and scanning verbs, and a hash-chained audit log (tamper-evident
  against application or database access, not host root). Network isolation
  between our own tenants is not on by default.
- **Agent workflow layer.** Runs, crews, skills, a tracker broker and guardrails
  sit on top of the boxes.
- **Stated security claims.** [`docs/security/CLAIMS.md`](security/CLAIMS.md)
  lists each security property and whether it is true today. Where it is not
  yet true, the page says so.

## Which one to pick

- Pick **OpenSandbox** if your application creates many short-lived sandboxes
  through an SDK, you run Kubernetes, and fast cold starts or microVM density
  matter most.
- Pick **Containarium** if the agent needs a persistent Linux machine it can
  SSH into, you want to self-host on plain Linux or VMs, and you need backup,
  recovery and tenancy controls around those machines.

## Open questions and caveats

- We have not run OpenSandbox ourselves; this comparison comes from reading its
  docs, specs and code.
- OpenSandbox's Firecracker runtime lives in a separate repository, so its
  density and latency claims are not verified here.
- Whether OpenSandbox's namespace-based tenancy holds against adversarial
  tenants is not documented in the upstream repo.
- Our `sandbox` verb's warm pool is not wired into the daemon yet.
