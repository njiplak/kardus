# System Architecture and Vertical Growth Roadmap

## 1. System Overview

Kardus makes any Linux VPS or homelab machine a managed host for remote boxes.
A user runs one Go CLI binary on a workstation to create, attach, sync, and manage remote boxes.
Kardus uses existing SSH credentials and rootless Linux containers.
Each box runs inside an isolated container with a dedicated network, a persistent volume, and a `tmux` session.

Kardus targets solo developers and small engineering teams who operate their own servers.
The system removes the need for a hosted control plane or nested virtualization.
Every growth layer adds capability and keeps the user commands of earlier layers.

## 2. Core Design Principles

1. **No microVMs on the critical path:** Kardus works on cheap VPS nodes, ARM servers, and homelabs without `/dev/kvm`.
2. **No central control server:** The CLI communicates directly with each host over SSH or Tailscale.
3. **Secrets and egress first:** Security prioritizes workstation secrets, injected tokens, and network egress over host OS survival.
4. **Clear userland separation:** The image controls the userland. Kardus checks host kernel and runtime features and reports differences in `kardus host check`.
5. **Host-owned box state:** Container labels and host state files hold the source of truth so any workstation can recover box inventory.
6. **Vertical growth:** Layer 1 gives immediate value with no host daemon. Higher layers build on the same Go interfaces.

## 3. Non-Goals

Kardus explicitly excludes the items below from its core design:

- **Hostile multi-tenant isolation:** Linux containers share the host kernel and do not replace microVMs for hostile attackers.
- **RAM checkpointing (CRIU):** Kardus keeps sessions alive by keeping the container running. A container stop ends all sessions and processes in the box. The `/workspace` volume stays after a stop.
- **Full cluster orchestration:** Kardus does not replace Kubernetes, Nomad, or Proxmox.
- **Public relay or web terminal:** Kardus does not host a public shell relay. Use Tailscale for NAT traversal to homelab hosts.
- **Application PaaS deployment:** Kardus manages developer and AI agent workspaces, not production web hosting.

## 4. High-Level Topology

```text
+--------------------------------------+
| Local Workstation                    |
|                                      |
|  kardus CLI (Go binary)              |
|  - Global config: $XDG_CONFIG_HOME   |
|  - Trust store:   $XDG_STATE_HOME    |
|  - Caches:        $XDG_CACHE_HOME    |
|  - SSH ControlMaster + HostClient    |
+------------------+-------------------+
                   |
                   | System ssh (existing keys / Tailscale SSH)
                   | All layers: ssh <host> <host-agent-path> agent stdio
                   | Layer 2: stdio process proxies to local daemon Unix socket
                   v
+--------------------------------------+     +--------------------------------------+
| Host A: Public VPS (Ubuntu 24.04)    |     | Host B: Homelab (RHEL 9 arm64)       |
| Non-root user + linger active        |     | Non-root user + linger active        |
|                                      |     |                                      |
| ~/.local/share/kardus/agent/<ver>/   |     | ~/.local/share/kardus/agent/<ver>/   |
| Rootless Podman (--userns=auto)      |     | Rootless Podman (--userns=auto)      |
|  ├── box: payments-dev [net, vol]    |     |  ├── box: ml-train [gpu, net, vol]   |
|  └── box: payments-ai  [net, vol]    |     |  └── box: browser  [shm, net, vol]   |
+--------------------------------------+     +--------------------------------------+
```

## 5. Single Static Binary in Dual Mode

Kardus compiles from one Go codebase (`ilzam.dev/kardus`) with `CGO_ENABLED=0`.
The build creates static binaries with zero shared library dependencies for four targets:

- `darwin/arm64` and `darwin/amd64` (workstation CLI)
- `linux/amd64` and `linux/arm64` (workstation CLI and host agent)

The same binary serves two roles:

1. **Client mode (`kardus <command>`):** Runs on the workstation, merges `kardus.yml`, picks a host, and opens SSH connections.
2. **Host agent mode (`kardus agent stdio`, `kardus agent exec`, `kardus agent daemon`):** Runs on the remote Linux host under `~/.local/share/kardus/agent/<version>/kardus`.

Layer 4 also builds a separate workstation binary (`kardus-mcp`) from the same Go codebase so remote host binaries exclude MCP dependencies.

### 5.1 Versioned Push-Bootstrap

A user does not log into each VPS to run manual shell install scripts.
When the CLI connects to a host, it checks `~/.local/share/kardus/agent/<cli-version>/kardus`.
If that exact version is missing, the CLI probes the host CPU architecture, checks the `minisign` signature locally, and streams the binary over SSH.

Kardus never overwrites an older host agent binary in place.
Two workstations on v0.2 and v0.3 run their own matching paths without replacing each other's binary.
Old binary versions stay on the host until the user runs `kardus host check --prune`.

### 5.2 One Transport Across All Layers

Kardus uses one transport pattern across Layer 1, Layer 2, Layer 3, and Layer 4:

- Every control session runs `ssh <host> ~/.local/share/kardus/agent/<version>/kardus agent stdio`.
- In Layer 1, the `agent stdio` process handles JSON-RPC requests directly and exits when SSH closes.
- In Layer 2, the `agent stdio` process dials the local daemon Unix socket and copies bytes in both directions.

This design follows the `docker system dial-stdio` pattern.
It keeps zero open HTTP ports, skips SSH stream forwarding (`AllowStreamLocalForwarding no`), and needs only one `HostClient` implementation.

## 6. Internal Architecture and Go Interfaces

The diagram and table below use the exact same eight Go interfaces across the CLI and host agent packages.

```text
Workstation CLI                             Remote Linux Host (host agent)
┌─────────────────────────────────┐         ┌─────────────────────────────────┐
│ CLI Commands                    │         │ agent stdio / exec / daemon     │
│  ├── ConfigLoader               │         │  ├── RuntimeDriver              │
│  ├── Scheduler                  │         │  └── VolumeStore                │
│  ├── SyncProvider               │         └─────────────────────────────────┘
│  ├── PreviewProvider            │                           ▲
│  └── HostClient ──► Transport ──┼─────────── SSH ───────────┘
└─────────────────────────────────┘
```

### 6.1 Table of Core Go Interfaces

| Interface | Side | Responsibility | Layer 1 Implementation | Later Implementations |
| :--- | :---: | :--- | :--- | :--- |
| `ConfigLoader` | CLI | Loads, merges, and checks global, project, and local manifests. | YAML loader with policy validator and trust check. | Adds MCP policy loader (Layer 4). |
| `Scheduler` | CLI | Resolves target host from explicit `host`, `need` tags, and placement cache. | Explicit host or user prompt on tag tie, cached locally. | Live host selection using `host.stats` (Layer 2). |
| `Transport` | CLI | Opens encrypted command streams and live TTYs to a host. | System `ssh` subprocess with Kardus-owned `ControlMaster`. | Optional pure-Go `x/crypto/ssh` driver. |
| `HostClient` | CLI | Sends typed JSON-RPC 2.0 calls to the host agent. | Newline JSON-RPC over `Transport` (`agent stdio`). | Same implementation (`agent stdio` proxies to Layer 2 daemon). |
| `SyncProvider` | CLI | Moves source code and build artifacts between workstation and box. | `git-remote-kardus` for code and safe tar stream for artifacts. | Two-way live sync with Mutagen or file watcher (Layer 3). |
| `PreviewProvider` | CLI | Routes traffic from outside to a localhost port on the host. | Private SSH local tunnel (`127.0.0.1`). | Caddy wildcard proxy, Tailscale Serve, or Cloudflare Tunnel (Layer 3). |
| `RuntimeDriver` | Host agent | Manages containers, networks, firewall rules, secrets `tmpfs`, and exec calls. | Rootless Podman driver (`--userns=auto`). | Optional Rootless Docker or Incus driver (Layer 3). |
| `VolumeStore` | Host agent | Manages per-box `/workspace` volumes and snapshots. | Named runtime volumes (`kardus-vol-<hash>`). | Snapshot and clone with image commit (Layer 2). Copy-on-write Btrfs or ZFS snapshots come with the Incus driver (Layer 3). |

## 7. State Ownership and File Locations

Kardus separates authoritative box state on each host from local configuration and caches on the workstation.

### 7.1 Host State (Source of Truth)

Each host stores two kinds of state under the non-root SSH user:

- **Creation-time facts (immutable):** Stored as OCI labels on each container and volume (including `dev.ilzam.kardus.spec_hash` for config drift checks).
- **Mutable box state:** Stored in `~/.local/state/kardus/boxes/<id>.json` (last activity time, `on_create` completion status, and current `idle_timeout`).

### 7.2 Workstation Files (XDG Layout)

When an XDG variable is unset (common on macOS), Kardus uses `~/.config`, `~/.local/state`, and `~/.cache`.

| Local Path | Default When XDG Unset | Purpose | Rebuildable From Hosts |
| :--- | :--- | :--- | :---: |
| `$XDG_CONFIG_HOME/kardus/kardus.yml` | `~/.config/kardus/kardus.yml` | Global manifest: owner, hosts, security policies, templates, MCP rules. | No (back up this file) |
| `$XDG_STATE_HOME/kardus/trust.json` | `~/.local/state/kardus/trust.json` | Approvals for project env names and `network.allow` domains (keyed by path + sorted sets). | No (security decision store) |
| `$XDG_CACHE_HOME/kardus/placement.json` | `~/.cache/kardus/placement.json` | Hint mapping `(scope, owner, project_id, box)` to the last known host. | Yes (rebuilt by querying all hosts) |
| `$XDG_CACHE_HOME/kardus/agents/<ver>/` | `~/.cache/kardus/agents/<ver>/` | Cached static Linux host agent binaries and `minisign` signatures. | Yes (re-downloaded from releases) |
| `$XDG_CACHE_HOME/kardus/ssh/%C` | `~/.cache/kardus/ssh/%C` | Short SSH `ControlMaster` sockets (stays under the macOS 104-byte path limit). | Yes (recreated on connect) |

## 8. Vertical Growth Roadmap

Each layer ships as a complete release.
A higher layer never silently changes the behavior of an existing manifest from a lower layer.

### 8.1 Layer 1: Thin Core (Daemonless over SSH)

Layer 1 builds a complete, secure multi-host box workflow with zero host daemons.

- **Host onboarding:** `kardus host add`, `kardus host check`, and versioned push-bootstrap with `minisign` checks.
- **Configuration:** Global `~/.config/kardus/kardus.yml`, project `./kardus.yml`, and `./kardus.local.yml`.
- **Box lifecycle:** `up` (with drift detection and `on_create` hooks), `sh`, `run`, `ls`, `stop`, `rm`.
- **Runtime:** Rootless Podman (`>= 4.9`, with `--userns=auto`) only. Layer 1 excludes Rootless Docker, rootful Docker, and nested containers.
- **Isolation:** One network per box, `tmpfs` secret injection, and hardened `services` sidecars for databases. Namespace firewall rules block metadata and private IP ranges, and `restricted` mode routes egress through a per-box proxy sidecar (fail closed until implemented).
- **Sync and previews:** `git-remote-kardus` (`sync.mode: git`, using `kardus://<box>` URLs) for code without Git tokens inside boxes, safe tar sync for artifacts, and private `127.0.0.1` SSH port tunnels.
- **Placement:** Explicit `host`, or one-time prompt when `need` matches more than one host, with refusal to duplicate if a matching host does not answer.

### 8.2 Layer 2: Host Smarts (User-Level Daemon)

Layer 2 adds `kardus agent daemon` as a `systemd --user` service listening on `$XDG_RUNTIME_DIR/kardus/agent.sock`.

- **Daemon upgrade rule:** The daemon runs the highest installed version registered with `kardus host daemon install`. Upgrading restarts the daemon cleanly and leaves running box containers untouched.
- **Opt-in idle reaper:** Stops a box only when `idle_timeout > 0` and three conditions hold for the full timeout. No `tmux` client attaches, no `kardus sh` or `kardus run` session stays open, and only init, `tmux`, and idle shells run. CPU load is an extra signal only.
- **Live placement:** `host.stats` reports free CPU, RAM, disk, and GPU count so `defaults.host: auto` picks the least loaded matching host.
- **Snapshots and cloning:** `kardus snap create`, `kardus snap ls`, `kardus snap rollback`, and `kardus clone`. Secrets live on `tmpfs` and never enter snapshot images.
- **Template pre-warming:** Background image pulls so new boxes start quickly.

### 8.3 Layer 3: Full Developer Workflows

Layer 3 adds advanced developer tooling on top of the Layer 2 host daemon.

- **Public HTTPS previews:** `kardus expose <box> 3000 --public` using a Caddy gateway VPS, Tailscale Serve, or an ephemeral Cloudflare Tunnel.
- **Live two-way sync:** Continuous synchronization with Mutagen or a file watcher for local editors.
- **Incus runtime driver:** Optional system containers with `systemd`, native nested containers, and copy-on-write ZFS or Btrfs snapshots without KVM.
- **Browser templates:** Images with Xvfb, Chromium, Playwright, and noVNC using explicit `shm_size` (for example, `2g`). Each browser template documents whether Chromium runs with user namespaces or `--no-sandbox`.

### 8.4 Layer 4: Automation and AI Agent Ecosystem

Layer 4 exposes Kardus to local scripts and AI agents with strict host-side guardrails.

- **Standalone MCP server binary (`kardus-mcp`):** Lets local AI agents call Kardus under global `mcp` limits (`allowed_hosts`, `allowed_actions`, and `forward_agent: false`).
- **Structured JSON CLI (`--json`):** Stable machine output and deterministic exit codes for scripts and CI pipelines.
