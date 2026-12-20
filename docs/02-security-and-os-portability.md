# Security Architecture and Host Portability

## 1. Threat Model and Trust Boundaries

Kardus runs software builds, tests, and AI agents on Linux hosts owned by the user.
Every security decision in this specification follows the trust levels and asset priority order below.

### 1.1 Supported Trust Levels

Kardus defines three workload trust levels:

1. **Trusted (Level 1):** Code that the user wrote and reviewed.
2. **Semi-trusted (Level 2):** Code that the user chose to run but did not read completely. Examples are third-party dependencies, cloned repositories, and AI agent actions.
3. **Hostile (Level 3):** Code from an attacker who actively targets the user or the host kernel.

Kardus **supports Level 1 and Level 2**.
Kardus **does not support Level 3**.

### 1.2 Asset Priority Order

A user can rebuild a disposable VPS in minutes, but recovering from a stolen secret is costly.
Kardus protects assets in the strict priority order below (highest priority first):

1. **Workstation secrets:** Local SSH keys, cloud credentials, browser profiles, and local files on the developer laptop.
2. **Secrets injected into boxes:** API keys and tokens sent into a running box.
3. **Other boxes on the same host:** Volumes, processes, and unauthenticated dev services inside sibling boxes.
4. **Host SSH user account:** `~/.ssh/authorized_keys`, `~/.local/share/kardus`, and user files on the host.
5. **Host operating system:** System packages and host kernel state.

### 1.3 Explicit Security Limits

WARNING: LINUX CONTAINERS SHARE THE HOST KERNEL. DO NOT USE KARDUS FOR LEVEL 3 HOSTILE WORKLOADS.

- A kernel exploit can escape a rootless container and access the host or sibling box volumes.
- A compromised host SSH user account can read all secrets that Kardus sends to that host later.
- A shared SSH user gives zero isolation between two team members. Teams must create one SSH user per person on a shared host.
- If a workload needs hardware isolation against hostile attackers, run it inside a dedicated microVM or a single-use VPS.

## 2. Privilege Separation (No Root SSH)

Kardus separates one-time host preparation from daily box operations.

| Phase | Needed Account | Network Exposure | Frequency |
| :--- | :--- | :--- | :--- |
| Host probe (`kardus host add`) | Normal non-root SSH user | SSH port only | Once per host |
| Optional bootstrap (`--bootstrap`) | Non-root user with `sudo` | SSH port only | Once if host software is missing |
| Daily operations (`up`, `sh`, `run`, `rm`) | Normal non-root SSH user | SSH port only | Continuous |
| Layer 2 daemon (`agent daemon`) | Non-root `systemd --user` service | Local Unix socket only | Background on host |

### 2.1 Non-Root SSH Rule

Kardus never needs `PermitRootLogin yes` on any VPS or homelab.
Each user connects with a personal unprivileged SSH account, such as `ilzam@vps`.
If a user passes `root@<host>` to `kardus host add`, the CLI prints a security warning and recommends a personal non-root user.

### 2.2 Read-Only Host Probe

When a user runs `kardus host add`, the CLI probes the host without calling `sudo` and without changing system packages.
If a supported runtime or `linger` setting is missing, the CLI stops and prints the exact host setup commands.
The user can review and run those commands manually, or pass `--bootstrap` to run them once with `sudo`.

## 3. Security Order of Container Runtimes

Layer 1 supports **Rootless Podman only** (`Podman >= 4.9`).
Standard rootful Docker maps container UID 1000 to host UID 1000 (often the SSH user `ubuntu`) and gives `docker` group members host root access.
Rootless Docker lacks per-container `--userns=auto` UID isolation and needs separate ownership and capability paths.
Every supported Linux distribution in the Layer 1 matrix installs Podman 4.9 or newer.

### 3.1 Layer 1 Runtime: Rootless Podman

Podman runs without a root daemon and isolates each box with `--userns=auto`.
With `--userns=auto`, Podman assigns each box its own subordinate UID and GID range from `/etc/subuid` and `/etc/subgid`.
Container root (`UID 0`) inside the box maps to an isolated subordinate UID, never to host root and never to the SSH user.

### 3.2 Deferred Runtimes (Later Layers)

The `RuntimeDriver` Go interface stays runtime-independent so later layers can add **Incus** (Layer 3) or **Rootless Docker** without redesign.
If a later layer adds rootful Docker, it must enforce `userns-remap` and fail `kardus host check` when `userns-remap` is off.

## 4. Mandatory Controls for Box Hardening

Kardus applies the controls below to every main box container **and every `services` sidecar container**.
A project `kardus.yml` can tighten resource and network limits, but it can never relax security controls.

| Control | Layer 1 Rule | Purpose |
| :--- | :--- | :--- |
| User namespace | `--userns=auto` | Isolates each box and sidecar into its own subordinate host UID and GID range. |
| Container user and caps | Container `UID 0` with `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID` only | Lets `apt`, `dnf`, and database init scripts work while keeping zero host privileges. |
| Privilege escalation | `--security-opt=no-new-privileges:true` | Blocks `setuid` binaries from gaining extra privileges. |
| Restart policy | `--restart=no` (never set a restart policy) | Makes sure every container start goes through `box.start` and installs firewall rules. |
| Dedicated box network | One container network per box | Stops lateral movement to dev services in sibling boxes and holds sidecars. |
| Process limit | `--pids-limit=512` | Stops fork bombs from starving the host process table. |
| Memory limit | `--memory=4g` (combined box + sidecars capped by host policy) | Stops one box group from causing host out-of-memory kills. |
| CPU limit | `--cpus=2` (combined box + sidecars capped by host policy) | Stops one build from freezing host SSH access. |
| Port binding | `127.0.0.1:<host_port>:<box_port>` | Blocks direct public internet access to box services. |
| Host bind mounts | Off in Layer 1 (named volumes only) | Removes denylist bypasses, socket mounts, and symlink mount escapes. |

### 4.1 Sidecar Security Rules (`services`)

Every sidecar container in `boxes.<name>.services` receives every control in the table above.
That includes `--userns=auto`, capability drops, `no-new-privileges`, `--restart=no`, namespace firewall rules, `allowed_registries`, digest resolution, and `spec_hash` tracking.
In Layer 1, sidecar `env` accepts literal `KEY=VALUE` entries only and never forwards workstation secrets.
Kardus sums the CPU and memory of the main box plus all sidecars and checks that total against `host.policy.max_cpus` and `host.policy.max_memory`.
A sidecar without its own `cpus`, `memory`, or `pids_limit` receives the `defaults` value, so every sidecar runs with a limit and counts toward the total.
Kardus rejects any limit that is zero, negative, or not a finite number.

NOTE: If a later layer adds host bind mounts, the host policy must list approved roots (`hosts.<name>.policy.mount_roots`). The host agent must resolve all symlinks before checking paths.

## 5. Network and Egress Security

Egress traffic is the main path for a semi-trusted AI agent or dependency to steal secrets or probe a homelab LAN.
Kardus secures both inbound and outbound traffic across the main box and every sidecar:

- **Zero open management ports:** Kardus never binds a host agent HTTP API to `0.0.0.0`. All control traffic flows through SSH.
- **Per-box network isolation:** Every box creates its own container network so boxes cannot connect to sibling boxes.
- **Localhost-only inbound ports:** Every declared box port binds to `127.0.0.1` on the host. Public previews need Layer 3 `--public` and host policy approval.
- **Project tightening only:** A project `./kardus.yml` can only move `network.mode` toward stricter isolation (`bridge` to `restricted` to `none`), never toward `bridge`. A project manifest cannot set `block_metadata: false` or `block_private: false`.
- **Default metadata and LAN egress blocks (Layer 1):** In every network mode, `block_metadata: true` blocks the cloud metadata addresses `169.254.169.254`, `fd00:ec2::254`, and `100.100.100.200`. `block_private: true` blocks RFC 1918, link-local, and IPv6 unique local ranges. It also blocks the RFC 6598 shared range `100.64.0.0/10`, which Tailscale uses for homelab hosts.
- **Namespace firewall lifecycle (Layer 1):** On every start of a box or sidecar, the host agent runs three steps. First, run `podman init` to create the network namespace without starting the process. Second, install firewall rules in that namespace. Third, run `podman start`. Because `--restart=no` is mandatory, no container starts outside `box.start`. `kardus host check` reports any running Kardus container missing firewall rules.
- **Per-box egress proxy sidecar (Layer 1 `restricted` mode):** In `network.mode: restricted`, Kardus runs a managed filtering proxy sidecar on the box network with that box's approved `allow` domains. Namespace firewall rules let outbound traffic reach only that proxy sidecar. Until the proxy sidecar exists, `kardus up` **fails closed** with exit code `5` for any `restricted` box (users can set `bridge` in `kardus.local.yml`).
- **Offline mode:** `network.mode: none` gives zero outbound network access for offline tests.

## 6. Secrets, `tmpfs` Injection, and Rotation

Secrets must never appear in container configuration, command arguments, host disk storage, or OCI snapshot images.

- **Never use `podman run -e KEY=VALUE` for secrets:** Environment flags expose values in process lists, `podman inspect`, runtime disk state, and Layer 2 `podman commit` snapshots.
- **Write secrets to `tmpfs` at `/run/kardus/env`:** Each box mounts a memory-only `tmpfs` at `/run/kardus` (`noexec`, `nosuid`, `nodev`). On every `kardus up` and `kardus sh`, and after `kardus snap rollback` or `kardus clone` recreates a declared box, the CLI streams current secrets over SSH stdin. `kardus run` reads the file but never writes it. The host agent writes `/run/kardus/env` owned by container `UID 0` with mode `0400` through `exec` stdin.
- **Strict env file format:** `/run/kardus/env` stores one `KEY=VALUE` pair per line. Every `KEY` must match `^[A-Za-z_][A-Za-z0-9_]*$`. Kardus rejects any value containing a newline (`\n`) or a NUL byte (`\0`).
- **Always load secrets in `agent exec` and safe shell profile:** For `kardus run` and `kardus sh`, `agent exec` always reads `/run/kardus/env`, passes `-e KEY` with no value to `podman exec`, and places each value in the `podman` child process environment. `agent exec` does **not** load secrets for `git-remote-kardus` or tar sync streams. The box image profile script reads `/run/kardus/env` without `source` or `eval` so untrusted values never run shell code:
  ```sh
  while IFS= read -r line; do export "$line"; done < /run/kardus/env
  ```
- **Keep box values out of host process settings:** The box can rewrite `/run/kardus/env` because it runs as container root. So `agent exec` never puts a key in the host `podman` environment when the host agent already has that key, or when the key changes host process behavior (`LD_*`, `PATH`, `CONTAINERS_*`, `GODEBUG`, proxy settings, and similar). Those keys stay readable inside the box through the profile script.
- **Secret rotation:** After a user rotates a token on the workstation, running `kardus up` or `kardus sh` rewrites `/run/kardus/env`. New shells and later `kardus run` calls immediately read the rotated values. Processes started before rotation keep their old environment until restarted.
- **Zero snapshot leakage:** Because `podman commit` never copies `tmpfs` mounts, snapshots and clones contain zero secrets. Integration tests must run `podman inspect` on a box and `podman image inspect` on a snapshot and fail if any secret value appears.
- **No Git tokens inside AI boxes:** With `git-remote-kardus` (`sync.mode: git`), the workstation pushes and fetches Git branches directly over SSH. AI boxes do not need `GITHUB_TOKEN` or host `~/.ssh` mounts.
- **Opt-in SSH agent forwarding:** Forwarding the workstation SSH agent needs the explicit `--forward-agent` flag on `kardus sh`. Kardus rejects forwarding when `policy.allow_forward_agent` is false or in MCP mode.

WARNING: WHILE `--forward-agent` IS ACTIVE, ANY PROCESS OR AI AGENT INSIDE THE BOX CAN REQUEST SIGNATURES FROM YOUR LOCAL SSH AGENT.

## 7. Input Validation, Remote Commands, and Safe Sync

### 7.1 Zero Remote Shell Joining

Every identifier must match strict character checks before SSH runs:

- Host names, box names, template names, and snapshot names must match `^[a-z0-9][a-z0-9-]{0,62}$`.
- Container images must pass OCI reference checks with no shell metacharacters.
- Control calls travel as newline-delimited JSON-RPC over stdin to `kardus agent stdio`.
- `kardus run`, `kardus sh`, `git-remote-kardus`, and tar sync encode requests as JSON and then base64url, then run `ssh <host> <host-agent-path> agent exec --req <base64url>`.
- Because base64url contains no shell metacharacters, the remote login shell cannot rewrite any user argument.
- The host agent decodes the request and calls `podman` directly with Go `exec.CommandContext` argument arrays, never through `sh -c`.

### 7.2 Safe Tar Extraction for `sync pull`

A semi-trusted box controls all bytes streamed during `kardus sync pull`.
To prevent path traversal and symlink escapes onto the workstation, the CLI enforces six mandatory extraction rules:

1. Reject any tar entry with an absolute path or any `..` path component.
2. Never follow symlinks during extraction.
3. Skip any symlink whose resolved target escapes the destination directory. Resolve the target one link at a time through the links that already exist, and refuse a `..` component after a name.
4. Read box files through runtime `exec` inside the container, never by reading host volume paths directly.
5. Confine all workstation file writes with Go `os.Root`, and cover the tar reader with Go fuzz tests.
6. Skip version control metadata (`.git`, `.hg`), every `kardus.local.yml`, and the root `kardus.yml`. Compare these names without case. Git configuration and hooks run code on the workstation.

Tar sync to the box (`kardus sync push` and `push-on-up`) never sends `kardus.local.yml` or the box `env_file`.
Secrets reach a box only through `/run/kardus/env`.

### 7.3 Untrusted Git Server Precautions (`sync.mode: git`)

Kardus treats the remote box as a semi-trusted Git server when fetching AI agent work:

- `kardus up` configures the remote fetch refspec strictly to `sync.branch_prefix` (for example, `+refs/heads/ai/*:refs/remotes/kardus/ai/*`). A fake `main` branch inside the box never appears in local refs.
- `kardus up` blocks recursive submodule fetches (`remote.kardus.fetch.recurseSubmodules=false` and `-c submodule.recurse=false`) for the Kardus remote.
- Keep the workstation Git binary patched against malicious repository CVEs (such as `CVE-2024-32002`).

## 8. Host Portability Across Linux Distributions

### 8.1 Separation of Host OS and Box OS

The image controls the userland.
Kardus checks host kernel and runtime features and reports differences in `kardus host check`.
The host probe reports kernel version, Podman version, SELinux or AppArmor status, and `cgroups` delegation.
It also reports `inotify` limits (`max_user_watches` and `max_user_instances`) and subordinate UID range size and overlaps.

### 8.2 Minimal Contract for Host Dependencies

| Host Item | Reason | Distro Coupling |
| :--- | :--- | :--- |
| OpenSSH server | Encrypted transport and authentication. | Present on every Linux VPS by default. |
| Static `kardus` binary | Built with `CGO_ENABLED=0` for `linux/amd64` and `linux/arm64`. | Zero `glibc` or `musl` version dependency. |
| Rootless Podman (`>= 4.9`) | Runs isolated containers, networks, firewall namespaces, and volumes. | Only external runtime needed on the host in Layer 1. |

Kardus does not need `tmux`, `rsync`, `python3`, `jq`, or `curl` on the host OS.
`tmux`, `git`, and `tar` live inside the box image, and file streams travel over SSH.
The workstation downloads and checks `minisign` signatures before uploading the host agent binary.

### 8.3 Minimum Runtime Version and Per-Release Bootstrap Matrix

Layer 1 needs **Rootless Podman >= 4.9** for `--userns=auto`, `pasta` rootless networking, CDI GPU devices, and modern rootless overlay support.
`kardus host check` fails if the installed Podman version is below `4.9`.
Each `--bootstrap` path also expands `/etc/subuid` and `/etc/subgid` for the SSH user with non-overlapping ranges (at least `655360` IDs):

```sh
sudo usermod --add-subuids <first>-<last> --add-subgids <first>-<last> <user>
```

`kardus host check` checks `/etc/subuid` and `/etc/subgid` and reports any range that is too small or overlaps another host user.
During `kardus host add --bootstrap`, Kardus parses `/etc/os-release` (`ID` and `VERSION_ID`) and selects the exact per-release command:

| Distro Release | Support Level | Bootstrap Command (Rootless Podman) | Notes |
| :--- | :--- | :--- | :--- |
| Ubuntu 24.04+ | Full (Layer 1–4) | `sudo apt-get update && sudo apt-get install -y podman uidmap passt` + `usermod --add-subuids/--add-subgids` | Ships Podman 4.9+. |
| Ubuntu 22.04 | Unsupported by default | Manual backport or upstream Podman >= 4.9 | Default repo ships Podman 3.4 (below minimum). `kardus host check` reports the version gap. |
| Debian 13+ | Full (Layer 1–4) | `sudo apt-get update && sudo apt-get install -y podman uidmap passt` + `usermod --add-subuids/--add-subgids` | Ships Podman 5.x with native kernel overlay and `pasta`. |
| Debian 12 | Unsupported by default | Manual backport or upstream Podman >= 4.9 | Default repo ships Podman 4.3 (below minimum). `kardus host check` reports the version gap. |
| RHEL 9 / Rocky 9 / AlmaLinux 9 | Full (Layer 1–4) | `sudo dnf install -y podman passt` + `usermod --add-subuids/--add-subgids` | SELinux stays enforcing. Named volumes receive automatic SELinux labels. |
| Fedora 40+ | Full (Layer 1–4) | `sudo dnf install -y podman passt` + `usermod --add-subuids/--add-subgids` | Podman 5.x and `pasta` are standard. SELinux stays enforcing. |
| Arch Linux | Full (Layer 1–4) | `sudo pacman -S --noconfirm podman passt` + `usermod --add-subuids/--add-subgids` | Check `subuid`/`subgid` ranges during `kardus host check`. |
| Alpine Linux | Layer 1 only (manual cgroup setup) | `sudo apk add podman shadow-uidmap` + `usermod --add-subuids/--add-subgids` | Uses OpenRC without `systemd --user` or default `XDG_RUNTIME_DIR`. Layer 2 daemon is not supported. |

### 8.4 Critical Cross-Distro Checks

#### Session Persistence (`systemd` Linger)

On `systemd` distributions, SSH logout stops the user's `systemd` slice.
That stop kills running rootless containers unless **linger** is active.
`kardus host check` inspects `/var/lib/systemd/linger/<user>`.
If linger is off, Kardus warns the user and offers `sudo loginctl enable-linger <user>` during `--bootstrap`.

#### Control Groups v2 (`cgroups v2`)

`kardus host check` splits cgroup failures into two distinct results with separate fix instructions:

1. **Host runs `cgroup v1`** (for example, Ubuntu 20.04 or RHEL 8): Kardus reports that the host needs the kernel boot parameter `systemd.unified_cgroup_hierarchy=1` and a reboot. A `systemd` drop-in file cannot fix `cgroup v1`.
2. **Host runs `cgroup v2` without delegated controllers:** Many hosts delegate only `memory` and `pids`, causing `--cpus` to fail in rootless mode. Kardus prints the `systemd` drop-in file (`/etc/systemd/system/user@.service.d/delegate.conf`) to delegate `cpu cpuset io memory pids`.

When a mandatory resource limit (`cpus`, `memory`, or `pids_limit`) cannot apply on the host, Kardus refuses to create the box unless the user passes `--allow-unlimited`.

#### Multi-Architecture Hosts (`amd64` and `arm64`)

Kardus detects each host's CPU architecture during `kardus host add` and adds an implicit tag (`arch:amd64` or `arch:arm64`).
Official Kardus base templates publish multi-arch OCI images so one `kardus.yml` runs on mixed `amd64` and `arm64` fleets.
