# Configuration Specification (`kardus.yml`)

## 1. Two-Level Configuration Model

Kardus splits configuration cleanly across **global** and **project** scopes.
This split keeps personal server addresses, host policies, and secret file paths out of Git repositories while letting every repository declare shareable box blueprints.

| File | Location | Committed to Git | Purpose |
| :--- | :--- | :---: | :--- |
| Global manifest | `$XDG_CONFIG_HOME/kardus/kardus.yml` (default `~/.config/kardus/kardus.yml`) | No | Defines owner, VPS and homelab hosts, host policies, MCP rules, global templates, defaults, and personal global boxes. |
| Project manifest | `./kardus.yml` (walks upward to Git root) | Yes | Defines shareable project boxes, sidecar services, ports, resource requests, sync rules, and repository templates. |
| Project local override | `./kardus.local.yml` | No (gitignored) | Overrides host pinning, personal env file paths, or extra resources for one workstation. |

## 2. Discovery and Precedence Rules

When a user runs a `kardus` command, the CLI searches for `./kardus.yml` in the current directory.
If not found, the CLI walks upward until it reaches a `.git` directory or the user's home directory.
If `./kardus.yml` exists, the CLI also checks the same directory for `./kardus.local.yml`.

Kardus merges configuration values in strict order from **highest priority** to **lowest priority**:

1. Command-line flags (`--host`, `--cpus`, `--memory`, `--image`, `--env`)
2. Workstation environment variables (`KARDUS_HOST`, `KARDUS_CONFIG`, `KARDUS_PROJECT_FILE`)
3. Project local override (`./kardus.local.yml`)
4. Project manifest (`./kardus.yml`)
5. Global manifest (`~/.config/kardus/kardus.yml`)
6. Built-in Kardus defaults

### 2.1 Merge Rules by Field Kind

Kardus applies explicit merge behavior per field kind so boxes never lose inherited template ports or env names silently:

- **Scalar fields** (such as `host`, `image`, `cpus`, `memory`, `shm_size`, `gpus`, `idle_timeout`): higher precedence replaces lower precedence.
- **Map fields** (such as `templates`, `boxes`, `services`, `network`): keys merge recursively, and higher precedence replaces matching keys.
- **Keyed list fields (`env` and `ports`):** Higher precedence merges by key (variable name for `env`, port number for `ports`) instead of wiping inherited entries. Use `env_unset` or `ports_unset` to remove an inherited entry explicitly.
- **Approved egress domains (`network.allow`):** Merges as the union of global entries, local entries, and user-approved project entries.
- **Plain list fields (`need`, `sync.exclude`, `on_create`):** Higher precedence replaces the list. An explicit empty list (`[]`) clears the inherited list in every manifest, template, and `defaults` section.

## 3. Global Manifest Schema (`~/.config/kardus/kardus.yml`)

The global manifest is the single source of truth for **owner**, **hosts**, **host policies**, and **MCP limits**.
It can also define reusable templates and personal global boxes.

```yaml
version: 1
owner: ilzam                  # Asked once during kardus init or first kardus host add

defaults:
  host: hetzner-eu            # Default host name, or "auto" (Layer 2 daemon)
  runtime: podman             # Layer 1 supports Rootless Podman only
  idle_timeout: 0             # Default off (0). Opt in per box when Layer 2 daemon runs.
  cpus: 2
  memory: 4g
  pids_limit: 512
  network:
    mode: bridge              # bridge | restricted | none
    block_metadata: true      # Default true in every mode (blocks 169.254.169.254)
    block_private: true       # Default true in every mode (blocks RFC 1918 + link-local)
  sync:
    mode: git                 # git (default for source) | manual | push-on-up (artifacts)
    branch_prefix: ai/
    exclude:
      - .git
      - node_modules
      - .venv
      - dist

mcp:
  allowed_hosts:
    - hetzner-eu
  allowed_actions:
    - box.list
    - box.create
    - box.start
    - box.stop
    - box.run
    - box.remove              # Excludes volume removal unless "box.remove_with_volumes" is listed
  forward_agent: false        # Always false in MCP mode

hosts:
  hetzner-eu:
    ssh: ilzam@203.0.113.10   # Uses ~/.ssh/config alias or user@host[:port]
    tags: [eu, fast-net, public-ip]
    runtime: podman
    policy:
      max_cpus: 4
      max_memory: 8g
      max_pids: 1024
      allow_public_expose: true
      allow_forward_agent: true
      allowed_registries:
        - ghcr.io
        - docker.io

  homelab:
    ssh: homelab-ts           # Alias from ~/.ssh/config (for example, Tailscale host)
    tags: [home, gpu, high-ram]
    runtime: podman
    policy:
      max_cpus: 8
      max_memory: 24g
      max_pids: 2048
      allow_gpu: true
      allow_public_expose: false

templates:
  base:
    image: ghcr.io/ilzam/kardus-base:latest
    shell: /bin/bash
    workdir: /workspace

  ai:
    extends: base
    image: ghcr.io/ilzam/kardus-ai:latest
    cpus: 4
    memory: 8g
    network:
      mode: restricted
      allow:
        - api.anthropic.com:443
        - api.openai.com:443
        - registry.npmjs.org:443
      block_metadata: true
      block_private: true
    env:
      - ANTHROPIC_API_KEY
      - OPENAI_API_KEY

  node:
    extends: base
    image: ghcr.io/ilzam/kardus-node22:latest
    ports:
      - 3000
      - 5173

# Optional personal global boxes usable from any folder
boxes:
  scratch:
    template: base
    host: hetzner-eu
```

## 4. Project Manifest Schema (`./kardus.yml`)

A project manifest lives in the root of a repository and defines one or more named boxes for that project.
It stays free of personal host names, IP addresses, usernames, and secret values.

```yaml
version: 1

project: payments-api         # Optional display name. The default ID comes from the Git remote URL.

templates:
  project-go:
    extends: base
    image: ghcr.io/ilzam/kardus-go126:latest

boxes:
  dev:
    template: project-go
    need: [fast-net]          # Tag selector matched against global hosts
    cpus: 2
    memory: 4g
    ports:
      - 8080
    services:
      db:
        image: docker.io/library/postgres:17
        env:
          - POSTGRES_PASSWORD=dev
    sync:
      mode: git
    env:
      - APP_ENV=development
      - DATABASE_URL=postgres://postgres:dev@db:5432/postgres
    on_create:
      - go mod download

  ai:
    template: ai
    need: [high-ram]
    cpus: 4
    memory: 8g
    env_unset:
      - OPENAI_API_KEY        # Remove an inherited env key from the "ai" template
    network:
      mode: restricted
      allow:
        - api.anthropic.com:443
        - proxy.golang.org:443
    sync:
      mode: git
      branch_prefix: ai/
```

NOTE: With `sync.mode: git` (`git-remote-kardus`), the workstation pushes and fetches branches over SSH. The `ai` box never needs a `GITHUB_TOKEN`.

## 5. Local Override Schema for Projects (`./kardus.local.yml`)

Developers add `kardus.local.yml` to `.gitignore`.
It lets each developer pin a project box to a personal host or load a local `.env` file without changing the shared `./kardus.yml`.

A repository can ship its own `kardus.local.yml`, so Kardus does not trust the file automatically:

- Kardus refuses a `kardus.local.yml` that Git tracks, with exit code `3`.
- When the file sets a field of a box, `kardus up` and `kardus sh` show the fields and ask for approval.
- Kardus stores the SHA-256 of the approved file content in `trust.json` and asks again after each change.
- Under `--json`, an unapproved file fails with exit code `3`.

```yaml
version: 1

boxes:
  dev:
    host: homelab             # Pin this project box to one personal host
    env_file: .env.local      # Load runtime secrets from an untracked local file
  ai:
    host: homelab
    cpus: 6
    memory: 16g
    idle_timeout: 45m
```

## 6. Field Reference and Scope Matrix

| Field Path | Type | Default | Merge | Global | Project | Local | Description |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `version` | integer | `1` | replace | Yes | Yes | Yes | Schema version identifier (`1`). |
| `owner` | string | prompted once | replace | Yes | **No** | **No** | Owner label saved on first `kardus init` or `kardus host add`. |
| `defaults.*` | map | built-in | recursive | Yes | **No** | **No** | Workstation-wide fallback settings. |
| `mcp.*` | map | deny all | recursive | Yes | **No** | **No** | Host and closed MCP action guardrails for Layer 4 `kardus-mcp`. |
| `hosts.<name>.ssh` | string | none | replace | Yes | **No** | **No** | SSH target (`user@host`, `user@host:port`, or `~/.ssh/config` alias). |
| `hosts.<name>.tags` | list | `[]` | replace | Yes | **No** | **No** | Capability tags matched by box `need` selectors. |
| `hosts.<name>.runtime` | string | `podman` | replace | Yes | **No** | **No** | Runtime engine (`podman` in Layer 1, with `incus` or `docker` optional later). |
| `hosts.<name>.policy.*` | map | strict | recursive | Yes | **No** | **No** | Resource caps (combined box + sidecars), GPU approval, exposure, and registry rules. |
| `project` | string | Git remote | replace | **No** | Yes | **No** | Readable project name stored in OCI labels. |
| `templates.<name>` | map | none | recursive | Yes | Yes | Yes | Reusable box blueprint (`extends`, `image`, `shell`, `workdir`, limits, ports, env). |
| `boxes.<name>.template` | string | `base` | replace | Yes | Yes | Yes | Template name referenced by this box. |
| `boxes.<name>.image` | string | template | replace | Yes | Yes | Yes | OCI image reference (resolved to a digest at creation and checked against `allowed_registries`). |
| `boxes.<name>.shell` | string | `/bin/bash` | replace | Yes | Yes | Yes | Absolute path of the shell that `kardus sh` starts (falls back to `/bin/sh`). |
| `boxes.<name>.workdir` | string | `/workspace` | replace | Yes | Yes | Yes | Absolute working directory for `kardus sh` and `kardus run`. |
| `boxes.<name>.host` | string | defaults | replace | Yes | **No** | Yes | Personal host name from global `hosts`. Forbidden in shared `./kardus.yml`. |
| `boxes.<name>.need` | list | `[]` | replace | Yes | Yes | Yes | Needed host tags, such as `[gpu]` or `[high-ram, arch:amd64]`. |
| `boxes.<name>.cpus` | number | `2` | replace | Yes | Yes | Yes | CPU cores requested (total box + sidecars must not exceed `host.policy.max_cpus`). |
| `boxes.<name>.memory` | string | `4g` | replace | Yes | Yes | Yes | Memory limit requested (total box + sidecars must not exceed `host.policy.max_memory`). |
| `boxes.<name>.pids_limit` | integer | `512` | replace | Yes | Yes | Yes | Process count cap (must not exceed `host.policy.max_pids`). |
| `boxes.<name>.gpus` | int or `"all"` | `0` | replace | Yes | Yes | Yes | GPU devices passed with CDI (`--device nvidia.com/gpu=...`). Needs `policy.allow_gpu: true`. |
| `boxes.<name>.shm_size` | string | `64m` | replace | Yes | Yes | Yes | Shared memory size for `/dev/shm` (for example, `2g` for Chromium browser templates). |
| `boxes.<name>.ports` | list | `[]` | by port | Yes | Yes | Yes | Container TCP ports mapped to `127.0.0.1` on the host. |
| `boxes.<name>.ports_unset` | list | `[]` | remove | Yes | Yes | Yes | Inherited template port numbers to remove from this box. |
| `boxes.<name>.services` | map | `{}` | recursive | Yes | Yes | Yes | Hardened sidecar containers (literal `KEY=VALUE` env only in Layer 1) on the box network. Unset sidecar `cpus`, `memory`, and `pids_limit` use the defaults. |
| `boxes.<name>.network.mode` | string | `bridge` | tighten only | Yes | Yes | Yes | `bridge`, `restricted`, or `none`. Project files can only tighten toward `none`. |
| `boxes.<name>.network.allow` | list | `[]` | union | Yes | Yes | Yes | Approved `host:port` egress destinations (DNS name or IP address, no wildcards or CIDR ranges) for `restricted` mode (project additions need trust approval). |
| `boxes.<name>.network.block_metadata` | bool | `true` | replace | Yes | **No** (`false`) | Yes | Blocks cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`). Project files cannot set `false`. |
| `boxes.<name>.network.block_private` | bool | `true` | replace | Yes | **No** (`false`) | Yes | Blocks RFC 1918, RFC 6598 (`100.64.0.0/10`), link-local, and IPv6 unique local ranges. Project files cannot set `false`. |
| `boxes.<name>.idle_timeout` | duration | `0` | replace | Yes | Yes | Yes | Layer 2 opt-in idle reaper timeout (`0` keeps the box running). Stored in host state file only. |
| `boxes.<name>.sync.mode` | string | `git` | replace | Yes | Yes | Yes | `git` (primary code transport), `manual` (tar artifacts), or `push-on-up` (tar artifacts). |
| `boxes.<name>.sync.branch_prefix` | string | `ai/` | replace | Yes | Yes | Yes | Sets the remote Git fetch refspec (`+refs/heads/<prefix>*:refs/remotes/kardus/<prefix>*`). |
| `boxes.<name>.sync.exclude` | list | defaults | replace | Yes | Yes | Yes | Exclude globs applied only to tar artifact sync. |
| `boxes.<name>.env` | list | `[]` | by key | Yes | Yes | Yes | `KEY=VALUE` literals or bare `KEY` names written to `/run/kardus/env` (`tmpfs`). |
| `boxes.<name>.env_unset` | list | `[]` | remove | Yes | Yes | Yes | Inherited template env keys to remove from this box. |
| `boxes.<name>.env_file` | string | none | replace | Yes | **No** | Yes | Local path to a `.env` file loaded at runtime (global or `kardus.local.yml` only). |
| `boxes.<name>.on_create` | list | `[]` | replace | Yes | Yes | Yes | Commands run inside the box container once after start and initial Git or tar sync. |

### 6.1 Layer 1 Warnings and Fail-Closed Rules

When a host does not run the Layer 2 daemon, the CLI prints a warning if a resolved manifest sets a Layer 2 daemon field:

- `idle_timeout` greater than `0`
- `defaults.host: auto`

Because `idle_timeout` defaults to `0`, installing the Layer 2 daemon never silently stops existing boxes.
By contrast, `network.mode: restricted` is a Layer 1 security control powered by a per-box proxy sidecar.
Until the proxy sidecar exists, `kardus up` **fails closed** with exit code `5` instead of printing a warning.

### 6.2 Limits of Tar Artifact Sync

`sync.mode: git` (`git-remote-kardus`) is the default transport for source code.
Tar sync (`manual` and `push-on-up`) targets build artifacts only and has three known limits:

- Tar extraction only adds and overwrites files. It does not remove files that the user removed locally.
- The default exclude list contains `.git`, so a box synced by tar alone has no Git history and no `git diff`.
- `kardus sync pull` overwrites matching local files without conflict detection.

### 6.3 Closed MCP Action Table (Layer 4)

The validator checks every entry in `mcp.allowed_actions` against the closed table below and rejects unknown names with exit code `2`:

| MCP Action Name | Underlying Host Agent Call | Extra Guardrail |
| :--- | :--- | :--- |
| `box.list` | `box.list` | Scoped to `mcp.allowed_hosts` only. |
| `box.create` | `box.create` + `box.env.write` | Fails with exit code `3` if env or `network.allow` trust is missing. |
| `box.start` | `box.start` + `box.env.write` | Never starts boxes on unlisted hosts. |
| `box.stop` | `box.stop` | Stops container and sidecars only. |
| `box.run` | `agent exec` (non-TTY) | `forward_agent` is always `false`. |
| `box.remove` | `box.remove` (`remove_volume: false`) | Never removes `/workspace` volumes. |
| `box.remove_with_volumes` | `box.remove` (`remove_volume: true`) | Opt-in only and omitted from default action lists. |

### 6.4 Editor Validation and Merge Inspection

Kardus generates one JSON Schema for each manifest kind from the same Go types and field registry that the parser uses.
The repository stores the generated files in `schemas/`, and `kardus config schema [global|project|local]` prints them.
To get editor completion and checks, add this first line to a manifest (adjust the relative path for your repository):

```text
# yaml-language-server: $schema=schemas/kardus.project.schema.json
```

Run `kardus config explain [box]` to see the merged value of every box field.
The output names the manifest and section that set each value, and it marks the fields that recreate the container when they change.
The command masks env values and lists the project env names and `network.allow` entries that still need trust approval.

NOTE: The field reference table in section 6 is generated from the field registry in `internal/config/fields.go`. Run `go test ./internal/config -run 'Docs|Schema' -update` after you change a field.

## 7. Safeguards for Semi-Trusted Project Manifests

Under the Level 2 threat model, a user can clone a third-party repository and run Kardus inside it.
Kardus enforces strict parse-time rules on every `./kardus.yml` (each rule must have a dedicated unit test):

- **No global sections in project files:** If `./kardus.yml` contains `owner`, `hosts`, `defaults`, or `mcp`, Kardus stops with exit code `3`.
- **No personal host pinning in project files:** `./kardus.yml` cannot set `boxes.<name>.host`. Shared manifests select hosts through `need` tags, while personal pinning lives in `./kardus.local.yml`.
- **No secret file theft:** `./kardus.yml` cannot set `env_file` (which can point at `~/.aws/credentials` or `/etc/passwd`). Only global config and `./kardus.local.yml` can set `env_file`. Kardus refuses a Git-tracked `./kardus.local.yml` and asks for approval of each new local file content.
- **No loosening of network rules:** `./kardus.yml` can only tighten `network.mode` (`bridge` to `restricted` to `none`). Project manifests cannot set `block_metadata: false` or `block_private: false`.
- **Content-keyed trust approval:** When `./kardus.yml` lists bare env names or `network.allow` domains, Kardus asks for approval. Kardus stores the approval in `$XDG_STATE_HOME/kardus/trust.json`. The key is the repository path plus the sorted env names and sorted `network.allow` domains. If either set grows after a `git pull`, Kardus prompts again. If either set shrinks, Kardus does not prompt again.
- **No automatic approval in scripted modes:** Under `--json`, `KARDUS_NON_INTERACTIVE=1`, or `kardus-mcp`, unapproved env names or `network.allow` domains fail immediately with exit code `3`. The JSON error carries reason `trust_approval_required` and `"needs_human": true`. `kardus up --dry-run` and `kardus inspect` report a pending approval as `trust_approval_required` without failing.
- **Literal sidecar env only:** Project sidecar definitions in `services` accept literal `KEY=VALUE` entries only, never bare workstation env names.
- **Limited sidecars only:** Every sidecar `cpus`, `memory`, and `pids_limit` value must be a finite positive number. A sidecar that sets no limit receives the `defaults` value, and Kardus counts that value toward the host policy caps.
- **No YAML indirection:** `./kardus.yml` cannot use YAML anchors (`&name`), aliases (`*name`), or merge keys (`<<`). These features can inject keys that the key-by-key audit does not see, so Kardus stops with exit code `3`.
- **Safe egress and Git names:** Each `network.allow` entry must name one DNS host or one IP address with a port. Kardus rejects wildcards and CIDR ranges. `sync.branch_prefix` accepts only letters, digits, `.`, `_`, `-`, and `/`, so a prefix cannot change the fetch refspec.
- **No privilege escalation fields:** Project and local manifests cannot set privileged mode, host namespaces, host bind mounts, or extra capabilities.
- **Strict policy caps and registry checks:** Combined box and sidecar requests that exceed `host.policy` caps, or images outside `allowed_registries`, fail with exit code `3`.
- **Container-only hooks:** `on_create` runs strictly inside the box container, never on the workstation or host OS.

## 8. Box Identity and Naming for Global and Project Boxes

Container names do not encode raw project and box strings, because hyphens and common folder names (`api`, `app`) cause collisions.
Instead, OCI labels carry the human-readable identity (`scope`, `owner`, `project`, `project_id`, `box`), and container names use one deterministic opaque hash:

- **Hash formula:** `first 12 hex characters of SHA-256(scope + "\0" + owner + "\0" + project_id + "\0" + box)`
- **Scope values:** `project` for repository boxes, or `global` (with empty `project_id`) for global boxes.
- **Container name:** `kardus-<12-hex-hash>`
- **Volume name:** `kardus-vol-<12-hex-hash>`
- **Network name:** `kardus-net-<12-hex-hash>`
- **Owner setup:** `kardus init` and the first `kardus host add` prompt once for `owner` and write it to the global manifest so all workstations share one identity.

### 8.1 Git Remote URL Normalization for `project_id`

When no `git` remote named `origin` exists, `project_id` uses the canonical repository root path.
When an `origin` remote exists, Kardus normalizes its URL with four deterministic rules:

1. Remove the transport scheme (`https://`, `http://`, `ssh://`, `git://`).
2. Remove any username prefix (such as `git@`).
3. Replace the SCP-style `:` host separator with `/` and lowercase the hostname.
4. Remove any trailing `/` or `.git` suffix.

Examples that produce the exact same `project_id` (`github.com/ilzam/payments-api`):

- `git@github.com:ilzam/payments-api.git`
- `ssh://git@GitHub.com/ilzam/payments-api.git`
- `https://github.com/ilzam/payments-api`

A repository remote URL can change after a rename.
`kardus ls --all` prints the `project_id` label so the user can locate older boxes on each host.

### 8.2 Box Resolution Rules in the CLI

When a user runs `kardus sh <name>`, `kardus up <name>`, or `git push kardus` (with URL `kardus://<name>`):

- If the current directory has `./kardus.yml` and `<name>` matches a project box, Kardus selects that project box.
- If the user omits `<name>` inside a project with one box (or a box named `dev`), Kardus selects that box.
- If `<name>` does not match a project box, Kardus checks global `boxes` in `~/.config/kardus/kardus.yml`.
- Passing `--global` (`-g`) forces Kardus to resolve `<name>` strictly from global boxes.
- Passing `--all` to `kardus ls` lists every global and project box owned by the current `owner` across all configured hosts, including `project_id`.
- When `need` matches more than one host in Layer 1 and no `host` value exists, the CLI prompts once and stores the choice in `$XDG_CACHE_HOME/kardus/placement.json`.
- If a matching host does not answer, `kardus up` refuses to create a duplicate box on another host and prints the unreachable host name.
