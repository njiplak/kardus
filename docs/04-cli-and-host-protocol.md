# CLI Specification, Workflows, and Host Agent Protocol

## 1. CLI Command Reference

The `kardus` binary contains all local client commands, the `git-remote-kardus` helper, and all host agent subcommands.
The standalone `kardus-mcp` binary runs the Layer 4 MCP stdio server on the workstation.

### 1.1 Layer 1 Commands (Core)

| Command | Summary |
| :--- | :--- |
| `kardus init` | Prompt for `owner` if unset globally, and create a starter `./kardus.yml` in the current directory. |
| `kardus host add <name> <ssh> [--tags] [--bootstrap]` | Prompt for `owner` on first run, probe a Linux host over SSH, push the versioned host agent, and register the host. |
| `kardus host ls` | List registered hosts with architecture, Podman version, tags, and reachability. |
| `kardus host check [name] [--prune]` | Check SSH, Podman `>= 4.9`, `subuid` range and overlaps, `cgroups v2`, `linger`, `inotify`, CDI GPUs, missing firewall rules on running boxes, and optionally remove old host agent versions. |
| `kardus host rm <name>` | Remove a host entry from global config (keeps remote containers unless `--purge` is set). |
| `kardus up [box] [--recreate] [--retry-hooks] [--allow-unlimited]` | Create or start a box and sidecars, apply firewall rules, detect drift, write `tmpfs` secrets, push Git `HEAD` or tar sync, and run `on_create`. |
| `kardus sh [box] [--forward-agent]` | Rewrite `tmpfs` secrets, load `/run/kardus/env`, and attach a live terminal to `tmux` (or shell fallback). |
| `kardus run [box] -- <cmd...>` | Load `/run/kardus/env`, run one command through `agent exec`, and return its exact exit code (`125` on setup error, `255` on mid-run disconnect). |
| `kardus sync push [box]` | Stream build artifacts or files into `/workspace` (tar mode only, use `git push` for source code). |
| `kardus sync pull [box] [path]` | Copy build artifacts from `/workspace` to the workstation under strict `os.Root` safety rules. |
| `kardus expose [box] <port>` | Open an encrypted local SSH tunnel (`127.0.0.1:<local>`) to a box port. |
| `kardus ls [--all]` | Query configured hosts and list box status, host, project, uptime, digest, and ports. `--all` adds a `PROJECT_ID` column and does not read the project manifest. |
| `kardus stop [box]` | Stop a running box container and its sidecars while keeping `/workspace`. |
| `kardus rm [box] [--volumes]` | Remove a box container, its dedicated network, and sidecars (plus `/workspace` with `--volumes`). Also removes a network, volume, and state file left without a container. |
| `kardus doctor` | Check local SSH config, manifest syntax, `git-remote-kardus` helper, and all hosts. |
| `kardus config explain [box]` | Print the merged box configuration, the manifest that set each field, pending trust approvals, and Layer 1 warnings. |
| `kardus config schema [global\|project\|local]` | Print the JSON Schema of one manifest kind for editor validation. |

### 1.2 Layer 2, Layer 3, and Layer 4 Commands

| Command | Layer | Summary |
| :--- | :---: | :--- |
| `kardus host daemon install <name>` | 2 | Install or upgrade the non-root `systemd --user` daemon after confirming which boxes have `idle_timeout > 0`. |
| `kardus snap create <box> <snap> [--force]` | 2 | Save the current filesystem and workspace state of a box as a named snapshot (zero secrets). Refuses an existing name without `--force`, and refuses a workspace link that points outside `/workspace`. |
| `kardus snap ls <box>` | 2 | List all snapshots stored for a box on its host. |
| `kardus snap rollback <box> <snap>` | 2 | Restore a box to an earlier saved snapshot. Checks the snapshot archive before any change, and recreates the container when the restore fails. |
| `kardus clone <box> <new-box>` | 2 | Create a new box from an existing box or snapshot. |
| `kardus expose <box> <port> --public` | 3 | Publish an HTTPS preview URL through Caddy, Tailscale Serve, or a Cloudflare Tunnel. |
| `kardus sync watch [box]` | 3 | Keep the local directory and remote `/workspace` synchronized in real time. |
| `kardus-mcp` | 4 | Start the standalone MCP stdio server bound by global `mcp.allowed_hosts` and closed `mcp.allowed_actions` guardrails. |

### 1.3 Common Global Flags

- `--config <path>`: Use an explicit global manifest path instead of `$XDG_CONFIG_HOME/kardus/kardus.yml`.
- `--file <path>`: Use an explicit project manifest path instead of `./kardus.yml`.
- `--global` (`-g`): Resolve box names strictly from global `boxes`.
- `--host <name>`: Override host placement for one command.
- `--json`: Print machine-readable JSON output. Never prompts for env or `network.allow` trust, and exits `3` if unapproved.
- `--verbose` (`-v`): Print diagnostic logs and SSH transport details.

## 2. Standard Operational Procedures

### 2.1 Onboard a New VPS or Homelab Host

1. Make sure you can connect with a personal non-root SSH account (`ssh ilzam@203.0.113.10`).
2. Run `kardus host add hetzner-eu ilzam@203.0.113.10 --tags eu,fast-net`.
3. If this is the first run, enter your `owner` name when prompted.
4. Wait for Kardus to probe OS, CPU architecture, Podman version, `subuid` range, `cgroups v2`, and `linger`.
5. If the probe reports missing software or inactive `linger`, review the printed host setup commands.
6. Run those commands manually on the host, or run `kardus host add hetzner-eu ilzam@203.0.113.10 --bootstrap`.
7. Run `kardus host check hetzner-eu` to confirm that all security and runtime checks pass.

NOTE: Kardus writes the host entry and `owner` to `~/.config/kardus/kardus.yml` and never changes any project directory.

### 2.2 Start a Project Box and Sync Code With Git

1. Open a terminal in the root directory of a repository that contains `./kardus.yml`.
2. Run `kardus up ai` to create the box, configure the `kardus` Git remote, push `HEAD`, and run `on_create`.
3. If the project manifest lists new local env names or `network.allow` domains, confirm the trust prompt.
4. Run `kardus sh ai` to attach to the `tmux` session inside the box.
5. Start the AI agent inside `tmux` and let it commit work on a branch such as `ai/fix-auth`.
6. Press `Ctrl-b d` to detach from `tmux`, or close the workstation lid.
7. Run `git fetch kardus` on the workstation to fetch `ai/*` branches and review the AI agent work.
8. To push newer local commits later, run `git push kardus HEAD`.

NOTE: `kardus up` pushes the last commit (`HEAD`), not uncommitted local files. `git push` uses the placement-free URL `kardus://ai` (resolved from box rules) and refuses to overwrite uncommitted changes inside `/workspace` (`receive.denyCurrentBranch=updateInstead`) with a clear error message.

### 2.3 Exact Order of `kardus up` Lifecycle Steps

When creating a new box, Kardus runs these five steps in strict order:

1. Create the box network, proxy sidecar (in `restricted` mode), `services` sidecars, and main container with `--restart=no`. Resolve all image tags to digests.
2. Start each sidecar and main container through `podman init`, namespace firewall installation, and `podman start`. Write secrets to `/run/kardus/env` (`0400`, `UID 0`) on `tmpfs`.
3. Sync initial workspace code before hooks run:
   - In `sync.mode: git`, initialize `/workspace` with `receive.denyCurrentBranch=updateInstead`.
   - Set the local `kardus` remote URL to `kardus://<box>` and set `fetch.recurseSubmodules=false`.
   - Set the fetch refspec to `+refs/heads/<prefix>*:refs/remotes/kardus/<prefix>*`, then push `HEAD`.
   - In `sync.mode: push-on-up`, stream the tar archive into `/workspace`.
4. Run every command in `on_create` inside the box container.
5. Record `on_create` completion and current `idle_timeout` in `~/.local/state/kardus/boxes/<id>.json`.

On every later `kardus up`, Kardus updates `idle_timeout` in `~/.local/state/kardus/boxes/<id>.json` and rewrites `/run/kardus/env` without recreating the container.
If any `on_create` command fails, Kardus keeps the box, prints the failed command, and lets the user re-run hooks with `kardus up --retry-hooks`.
If `dev.ilzam.kardus.spec_hash` differs from the current spec, `kardus up` prints the changed fields.
After confirmation (or with `--recreate`), Kardus recreates the container and keeps `/workspace`.

### 2.4 Expose a Web Server Running Inside a Box

1. Start the web server inside the box on `0.0.0.0:3000`.
2. On the local workstation, run `kardus expose dev 3000`.
3. Open `http://127.0.0.1:3000` in the local browser.
4. Press `Ctrl-c` in the terminal to close the SSH tunnel.

## 3. Versioned Push-Bootstrap and `minisign` Check

The CLI uses the system `ssh` binary with a Kardus-owned `ControlMaster` socket at `~/.cache/kardus/ssh/%C` (or `$XDG_CACHE_HOME/kardus/ssh/%C`).
Using `%C` keeps the socket path short and safe under the macOS 104-byte Unix socket limit without needing `XDG_RUNTIME_DIR`.
One multiplexed connection handles the hello handshake and all RPC calls for that command.

```text
Workstation CLI                                    Remote Linux Host (non-root SSH)
      |                                                          |
      |--- 1. ssh <host> ~/.local/share/kardus/agent/<ver>/kardus agent stdio --->|
      |                                                          |
      |  [If remote version path is missing (exit 127)]          |
      |--- 2. Probe: uname -m && cat /etc/os-release ----------->|
      |<-- 3. arch + distro metadata ----------------------------|
      |--- 4. Verify minisign signature on workstation locally   |
      |--- 5. Stream verified static Linux binary over SSH ----->|
      |       to ~/.local/share/kardus/agent/<ver>/kardus.tmp    |
      |--- 6. Check SHA-256 + chmod 0700 + atomic mv ----------->|
      |       to ~/.local/share/kardus/agent/<ver>/kardus        |
      |                                                          |
      |--- 7. Launch <ver>/kardus agent stdio ------------------>|
      |<-- 8. Fixed banner line: KARDUS-AGENT 1 -----------------|
      |--- 9. agent.hello (CLI version + protocol min/max) ----->|
      |<-- 10. agent_version + negotiated protocol + schema -----|
      |<== 11. Bidirectional JSON-RPC 2.0 over stdin/stdout ====>|
```

### 3.1 Binary Origin and Multi-Workstation Rules

- **Signature origin check:** Releases include a `minisign` signature. The CLI embeds one public key and checks the signature locally before uploading the binary to any host. Any hash reported by a remote binary is a cache hint only, never a security proof.
- **No in-place replacement:** Each version installs under `~/.local/share/kardus/agent/<version>/kardus`. Workstations on v0.2 and v0.3 run side by side without replacing each other's binary.
- **Version cleanup:** Running `kardus host check --prune` removes unused older host agent directories on the host.
- **Offline hosts:** Because the workstation downloads and checks the binary locally, the host VPS or homelab never needs outbound access to GitHub for updates.
- **Development builds:** A `-dev` build has no embedded public key. It can upload a local binary with `--agent-binary <path>` (or `KARDUS_AGENT_BINARY`) and prints a warning, because it cannot prove the binary origin. Release builds refuse every unsigned binary.
- **Alternate SSH config:** Set `KARDUS_SSH_CONFIG` to pass an extra `ssh_config` file (`ssh -F`). The integration tests use it to reach a disposable test host.

## 4. Wire Protocol for the Host Agent (JSON-RPC 2.0)

### 4.1 Transport, Banner, and Base64url Exec Framing

- **One control transport in all layers:** The CLI runs `ssh -T <host> ~/.local/share/kardus/agent/<ver>/kardus agent stdio`. In Layer 2, `agent stdio` dials `$XDG_RUNTIME_DIR/kardus/agent.sock` (mode `0600`) and copies bytes in both directions.
- **Banner framing on both `agent stdio` and `agent exec`:** Immediately on startup, both `agent stdio` and `agent exec` write one fixed line on stdout: `KARDUS-AGENT 1`. The CLI discards all stdout bytes before that banner (such as `~/.bashrc` output) on every channel. In TTY mode, the CLI also removes the banner before showing terminal output. Integration tests with a noisy `~/.bashrc` must cover `agent stdio`, `git push`, `git fetch`, `kardus sync pull`, and `kardus run`.
- **Zero-quoting command channel (`kardus run`, `kardus sh`, `git-remote-kardus`, `sync`):** The CLI encodes the request as JSON, encodes that JSON as `base64url` (zero shell metacharacters), and runs:
  ```text
  ssh <host> ~/.local/share/kardus/agent/<ver>/kardus agent exec --req <base64url>
  ```
  The host agent prints `KARDUS-AGENT 1`, decodes the request, and calls `podman` directly with Go `exec.CommandContext` argument arrays. For `kardus run` and `kardus sh`, `agent exec` always reads `/run/kardus/env`, passes `-e KEY` without values to `podman exec`, and puts values in the `podman` child process environment. For `git-remote-kardus` and tar streams, `agent exec` skips loading secrets.

### 4.2 Protocol Method Catalog

| Method | Layer | Request Params | Response Payload |
| :--- | :---: | :--- | :--- |
| `agent.hello` | 1 | `{"cli_version":"0.1.0","protocol":{"min":1,"max":1}}` | `agent_version`, negotiated `protocol`, supported `label_schema`. |
| `host.info` | 1 | `{}` | OS ID, release, kernel, arch, Podman version, rootless flag, `subuid` count and overlap status, SELinux mode, `linger`, `cgroups` version and controllers, `inotify` limits, CDI GPU list, running boxes missing firewall rules. |
| `host.stats` | 2 | `{}` | Total and free CPU cores, RAM bytes, disk bytes, GPU count, active box count. |
| `box.list` | 1 | `{"owner":"ilzam","project":""}` | Array of box records built from OCI labels, live container status, and host state files. |
| `box.create` | 1 | `scope`, `owner`, `project`, `project_id`, `box`, `image`, `spec_hash`, limits, `gpus`, `shm_size`, `ports`, `services`, `network`. | Derived opaque container ID, resolved image digests (main + sidecars), mapped `127.0.0.1` ports, volume name, network name. |
| `box.env.write` | 1 | `{"id":"kardus-9f8e7d6c5b4a"}` (validated `KEY=VALUE` lines sent over stdin) | Confirmation that `/run/kardus/env` (`0400`, `UID 0`) was updated on `tmpfs`. |
| `box.start` | 1 | `{"id":"kardus-9f8e7d6c5b4a","idle_timeout":"0"}` | Running status (after `podman init`, namespace firewall rules, and `podman start`) and mapped `127.0.0.1` ports. |
| `box.stop` | 1 | `{"id":"kardus-9f8e7d6c5b4a","timeout_sec":10}` | Stopped status for box and sidecars. |
| `box.remove` | 1 | `{"id":"kardus-9f8e7d6c5b4a","remove_volume":false}` | Removed status for container, sidecars, network, and optional volume. |
| `box.inspect` | 1 | `{"id":"kardus-9f8e7d6c5b4a"}` | Live status, PIDs, memory usage, mapped ports, `spec_hash`, mutable host state. |
| `box.state.update` | 1 | `{"id":"kardus-9f8e7d6c5b4a","on_create_done":true,"idle_timeout":"45m"}` | Confirmation that the mutable host state file was updated. |
| `box.snapshot` | 2 | `{"id":"kardus-9f8e7d6c5b4a","name":"before-refactor"}` | Snapshot ID, timestamp, storage driver (`commit`, `btrfs`, `zfs`). |
| `box.rollback` | 2 | `{"id":"kardus-9f8e7d6c5b4a","name":"before-refactor"}` | Restored box ID and status. |
| `box.clone` | 2 | `{"source":"kardus-9f8e7d6c5b4a","snapshot":"","target_box":"try2"}` | New derived box ID and mapped ports. |

### 4.3 Example Handshake and Box Creation Messages

Protocol negotiation handshake (`agent.hello`):

```json
{"jsonrpc":"2.0","id":0,"method":"agent.hello","params":{"cli_version":"0.1.0","protocol":{"min":1,"max":1}}}
{"jsonrpc":"2.0","id":0,"result":{"agent_version":"0.1.0","protocol":1,"label_schema":1}}
```

The request sends `scope`, `owner`, `project`, `project_id`, and `box` only.
The CLI and the host agent derive the opaque ID with one shared Go function (`SHA-256(scope + "\0" + owner + "\0" + project_id + "\0" + box)`).

```json
{"jsonrpc":"2.0","id":1,"method":"box.create","params":{"scope":"project","owner":"ilzam","project":"payments-api","project_id":"github.com/ilzam/payments-api","box":"dev","image":"ghcr.io/ilzam/kardus-go126:latest","spec_hash":"e3b0c44298fc","cpus":2,"memory":"4g","pids_limit":512,"shm_size":"64m","network":{"mode":"bridge","block_metadata":true,"block_private":true},"ports":[8080]}}
```

Response returned by the host agent:

```json
{"jsonrpc":"2.0","id":1,"result":{"id":"kardus-9f8e7d6c5b4a","runtime":"podman","rootless":true,"image_digest":"sha256:4a1b...","status":"running","volume":"kardus-vol-9f8e7d6c5b4a","network":"kardus-net-9f8e7d6c5b4a","ports":{"8080":"127.0.0.1:41823"}}}
```

### 4.4 Safe Tar Stream for Artifacts

When the user runs `kardus sync pull <box> [path]`:

1. The CLI invokes `agent exec --req <base64url>` to run tar streaming **inside the container namespace** under `/workspace`.
2. The host agent never reads host volume directories directly, stopping container symlinks from pointing at host files.
3. The CLI tar reader checks every header: rejects absolute paths, rejects `..` entries, skips escaping symlinks, and writes files strictly inside Go `os.Root`.

## 5. Host Container Labels, State Files, and Image Contract

### 5.1 Creation-Time OCI Labels (Immutable)

Container and volume labels hold creation-time facts only.
A host agent refuses to change any box whose `dev.ilzam.kardus.schema` value is higher than the schema version supported by that host agent.

| Label Key | Example Value | Purpose |
| :--- | :--- | :--- |
| `dev.ilzam.kardus.managed` | `true` | Marks containers, sidecars, networks, and volumes owned by Kardus. |
| `dev.ilzam.kardus.schema` | `1` | Label schema version checked before any mutating operation. |
| `dev.ilzam.kardus.owner` | `ilzam` | Owner identifier from global `owner` config. |
| `dev.ilzam.kardus.scope` | `project` or `global` | Separates project boxes from global boxes. |
| `dev.ilzam.kardus.project` | `payments-api` | Human-readable project name. |
| `dev.ilzam.kardus.project_id` | `github.com/ilzam/payments-api` | Canonical project identifier used in box ID hashing. |
| `dev.ilzam.kardus.box` | `dev` | Logical box name from `kardus.yml`. |
| `dev.ilzam.kardus.service` | `db` | Sidecar service name. Kardus sets this label only on sidecar containers. |
| `dev.ilzam.kardus.template` | `project-go` | Template name used at creation. |
| `dev.ilzam.kardus.image_digest` | `sha256:4a1b...` | Immutable OCI digest resolved at box creation. |
| `dev.ilzam.kardus.spec_hash` | `e3b0c44298fc` | SHA-256 hash of creation-time box spec for `kardus up` drift checks. |
| `dev.ilzam.kardus.created_at` | `2026-12-20T09:00:00Z` | RFC 3339 creation timestamp. |

### 5.2 Inputs of `dev.ilzam.kardus.spec_hash`

`spec_hash` hashes canonical JSON of creation-time fields that need container recreation when changed:

- **Included in `spec_hash`:** `image`, `cpus`, `memory`, `pids_limit`, `gpus`, `shm_size`, `ports`, `network`, and `services`.
- **Excluded from `spec_hash`:** `env`, `env_unset`, `idle_timeout`, `on_create`, and `sync`.

Because `env` lives on `tmpfs` and `idle_timeout` lives in the host state file, editing either field never recreates the container.
A running AI agent keeps working without interruption.

### 5.3 Volumes, Networks, and Mutable Host State

- **Volume name:** `kardus-vol-<12-hex-hash>`, carrying the same OCI labels as the container and mounted at `/workspace`.
- **Network name:** `kardus-net-<12-hex-hash>`, isolated per box and shared only with that box's declared `services` sidecars and proxy sidecar.
- **Mutable host state file:** `~/.local/state/kardus/boxes/<id>.json` stores values that change after creation (`on_create` status, last activity timestamp, and current `idle_timeout` updated on each `kardus up`).

### 5.4 Box Image Contract

Official Kardus templates follow this contract:

| Item | Expected Setup | Fallback for Third-Party Images (for example, `node:22`) |
| :--- | :--- | :--- |
| Container shell | `/bin/bash` (or template `shell`) | Uses `/bin/sh` if `/bin/bash` is missing. |
| `tmux` | Installed in image for persistent sessions | `kardus sh` prints a one-line notice and attaches directly to `/bin/sh`. |
| `git` | Installed in image for `sync.mode: git` | `kardus up` and `git push` print a clear error telling the user to install `git` in the image or use tar sync. |
| `tar` | Installed in image for `kardus sync push` and `kardus sync pull` | `kardus sync` prints a clear error telling the user to install `tar` in the image or use `sync.mode: git`. |
| `/workspace` owner | Writable by container `UID 0` (`--userns=auto` Podman) | Host agent sets `/workspace` ownership to `UID 0` once during initial volume creation. |
| Secret env loading | Profile script runs `while IFS= read -r line; do export "$line"; done < /run/kardus/env` | `agent exec` always loads `/run/kardus/env` for every `kardus run` and `kardus sh` call (never using `source` or `eval`). |
| Image tag pinning | Templates may list readable tags (such as `:latest`) | Host agent resolves the tag to an immutable OCI digest on creation and saves it in `dev.ilzam.kardus.image_digest`. |

## 6. Error Model and Exit Codes

Exit codes stay unambiguous so shell scripts and AI agents never confuse a failed remote test with a Kardus transport error.

### 6.1 Exit Codes for `kardus run`

- When the remote command finishes, `kardus run` exits with the **exact exit code of the remote command**.
- When Kardus fails before the remote command starts (SSH failure, invalid config, or policy error), `kardus run` exits with **`125`**. It prints the error category on stderr and in the `--json` error object.
- When the SSH connection drops while the remote command runs, `kardus run` exits with **`255`** (matching `ssh`). It prints `"remote result unknown"` and the box name on stderr because the remote command may still run inside the box.

### 6.2 Exit Codes for All Other Commands

| Exit Code | Category | Meaning |
| :---: | :--- | :--- |
| `0` | Success | Command completed with no errors. |
| `1` | General error | Unexpected runtime or internal failure. |
| `2` | Usage or config error | Invalid CLI flags, invalid `kardus.yml`, unknown MCP action name, or unknown box name. |
| `3` | Policy or trust error | Project manifest violated global host policy, MCP limits, or lacked env or `network.allow` trust approval. |
| `4` | Transport error | SSH connection failed, host unreachable, or authentication rejected. |
| `5` | Host prerequisite error | Podman below `4.9`, missing `cgroups v2` controller, invalid `subuid` range, inactive `linger`, or unimplemented `restricted` proxy sidecar. |
