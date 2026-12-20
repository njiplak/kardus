# Kardus Design Documentation

## 1. Purpose

This documentation defines the design for **Kardus** (`ilzam.dev/kardus`).
Kardus is a command-line tool and host agent written in Go.
Kardus makes any Linux VPS or homelab machine a managed host for remote boxes.
Users offload software builds, AI agents, tests, and remote shell tasks from a workstation to remote hosts.
Kardus uses standard Linux containers and SSH.
Kardus does not need microVMs or nested virtualization.

## 2. Document Index

| Document | Scope |
| :--- | :--- |
| [01-architecture.md](01-architecture.md) | System topology, dual-mode binary design, Go interfaces, local and host state, and growth layers. |
| [02-security-and-os-portability.md](02-security-and-os-portability.md) | Trust levels, asset order, non-root privilege separation, egress control, secret handling, and host portability. |
| [03-config-kardus-yml.md](03-config-kardus-yml.md) | Global and project `kardus.yml` schemas, merge rules, MCP limits, and untrusted repository safeguards. |
| [04-cli-and-host-protocol.md](04-cli-and-host-protocol.md) | CLI commands, operational procedures, JSON-RPC host protocol, image contract, and exit codes. |
| [RELEASING.md](RELEASING.md) | Signing key setup, the tag-based release workflow, and reproducible build checks. |

## 3. Writing Standard (ASD-STE100)

All design documents in this folder follow **ASD-STE100 (Simplified Technical English)**:

- Descriptive sentences contain a maximum of 25 words.
- Procedural steps contain a maximum of 20 words and start with an imperative verb.
- Paragraphs contain a maximum of 6 sentences and cover one topic.
- Text uses active voice and approved words with one clear meaning.
- Text contains no semicolons, no Latin abbreviations, and no phrasal verbs.
- Technical noun clusters contain a maximum of 3 words.

## 4. Project Technical Lexicon

ASD-STE100 lets a project declare Technical Nouns (TN) and Technical Verbs (TV) for its domain.
Each noun below has one meaning across all Kardus documents.
Use `box` for the Kardus concept and `container` for the runtime object.

### 4.1 Technical Nouns (TN)

| Term | Meaning in Kardus |
| :--- | :--- |
| `AI agent` | An AI coding tool that runs tasks inside a box or calls Kardus through MCP. |
| `architecture` | The CPU instruction set of a machine, such as `amd64` or `arm64`. |
| `bootstrap` | The one-time setup step that installs missing software on a host. |
| `box` | A Kardus-managed remote workspace backed by a container, network, and volume. |
| `capability` | A Linux kernel privilege flag assigned to or removed from a process. |
| `CDI` | Container Device Interface used to pass host GPUs to a container. |
| `cgroup` | A Linux kernel control group that limits CPU, memory, and process counts. |
| `CLI` | The local `kardus` command-line program on the user workstation. |
| `container` | An isolated Linux userland process managed by Podman (or Incus in Layer 3). |
| `daemon` | The Layer 2 background service on a host that listens on a Unix socket. |
| `digest` | An immutable SHA-256 content identifier for an OCI container image. |
| `distro` | A Linux operating system distribution, such as Ubuntu, Debian, or RHEL. |
| `Docker` | An optional container runtime engine (`docker`) deferred past Layer 1. |
| `driver` | An internal Go module that adapts Kardus to one runtime or transport. |
| `homelab` | A local Linux server operated by the user on a private network. |
| `host` / `node` | A Linux VPS or homelab machine registered in Kardus. |
| `host agent` | The static remote `kardus` binary that runs on a Linux host. |
| `image` | An OCI container image used to create a box filesystem. |
| `Incus` | The system container manager (`incus`) planned for Layer 3. |
| `JSON-RPC` | The structured JSON request and response protocol between the CLI and the host agent. |
| `linger` | The `systemd` setting that keeps user services active after SSH logout. |
| `manifest` | A YAML configuration file (`kardus.yml` or `kardus.local.yml`). |
| `MCP` | Model Context Protocol for tool calls from an AI agent. |
| `minisign` | A public-key signature tool used to check the origin of release binaries. |
| `namespace` | A Linux kernel isolation boundary for users, processes, mounts, or networks. |
| `pasta` | The default rootless networking backend in modern Podman releases. |
| `Podman` | The daemonless container runtime engine (`podman`). |
| `port` | A TCP or UDP network endpoint opened by a process in a box. |
| `preview` | A local or public HTTPS endpoint routed to a box port. |
| `runtime` | The container engine on a host: Rootless Podman in Layer 1, with Incus or Rootless Docker optional later. |
| `SELinux` | Security-Enhanced Linux mandatory access control on RHEL and Fedora hosts. |
| `sidecar` | A helper container, such as an egress proxy or database, that shares the private network of one box. |
| `snapshot` | A saved filesystem state of a box that Kardus can restore or clone. |
| `SSH` | Secure Shell transport protocol for encrypted remote access. |
| `SSH agent` | The local key management process on the workstation used by `--forward-agent`. |
| `Tailscale` | A WireGuard mesh network that connects workstations, VPSes, and homelabs. |
| `template` | A reusable named blueprint that defines an image, limits, and defaults. |
| `tmpfs` | A memory-backed Linux filesystem whose files never touch disk or image commits. |
| `tmux` | A terminal multiplexer inside a box that keeps shell sessions alive while the container runs. |
| `tunnel` | An encrypted network path that forwards traffic between endpoints. |
| `Unix socket` | A local filesystem socket file used for inter-process communication. |
| `volume` | A named persistent storage area managed by the container runtime. |
| `VPS` | A virtual private server hosted by a cloud vendor. |
| `workspace` | The persistent project directory mounted at `/workspace` inside a box. |

### 4.2 Technical Verbs (TV)

| Term | Meaning in Kardus |
| :--- | :--- |
| `attach` | Connect a local terminal session to a running box shell or `tmux` session. |
| `bootstrap` | Install needed host software and configure a new Linux node. |
| `clone` | Create a new box copy from an existing box or snapshot. |
| `commit` | Save the changed container filesystem layer as a local OCI image. |
| `expose` | Route a box port to a local port or a public HTTPS preview URL. |
| `forward` | Pass network traffic or an SSH agent socket through an SSH connection. |
| `offload` | Move computation or AI agent tasks from the local workstation to a remote host. |
| `probe` | Inspect a remote host over SSH without making changes to the system. |
| `reap` | Stop idle boxes automatically to release host memory and CPU. |
| `rollback` | Restore a box filesystem to an earlier saved snapshot. |
| `run` | Start and operate a command or binary on a workstation, host, or box. |
| `sync` | Transfer project files or artifacts between the workstation and a box workspace. |
