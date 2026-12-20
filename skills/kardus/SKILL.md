---
name: kardus
description: Run, test, snapshot, and roll back code in a remote Kardus box over SSH. Use when a repository has a kardus.yml, or when the user asks to run something in a Kardus box.
---

# Kardus for coding agents

Kardus runs isolated Linux container boxes on the user's own hosts over SSH. A box has
a persistent `/workspace`. Secrets reach the box only through `/run/kardus/env`.

## Rules

- Always pass `--json`, or set `KARDUS_JSON=1` once for the session. Stdout is then one
  JSON object, warnings are in its `warnings` field, and Kardus never prompts.
- Never run `kardus sh`. It needs a terminal. Use `kardus run <box> -- <cmd>`.
- Never run `kardus expose` to check a service. It blocks until Ctrl-C. Check the service
  from inside the box instead: `kardus run dev -- curl -fsS localhost:3000/health`.
- Always pass `--timeout` to `kardus run`. On timeout, Kardus stops the command's
  processes in the box and exits with `124`.
- Read the exit code. `kardus run` returns the command's own exit code. `125` means the
  command did not start, `255` means the connection dropped and the result is unknown.

## On failure

A failed command prints `{"error": {...}}` on stderr. Read these fields:

- `needs_human: true` (every exit code `3`): **stop**. Tell the user what `message` says
  and ask them to act, for example to approve trust by running the same command in their
  terminal. Do not retry: retrying cannot approve anything.
- `reason`: a stable string to branch on, for example `box_not_found`, `box_stopped`,
  `snapshot_exists`, `snapshot_not_found`, `host_unreachable`, `command_timed_out`.
- `hint`: the next step, for example `run: kardus up dev`.

## Standard loop

```sh
kardus inspect dev --json                  # where the box runs, status, drift, snapshots
kardus up dev --dry-run --json             # optional: what up would do, changes nothing
kardus up dev --json                       # create or start the box
kardus snap create dev pre-edit --force --json
kardus run dev --json --timeout 10m -- npm test
# tests broke the box state:
kardus snap rollback dev pre-edit --json   # restores files and /workspace, rewrites env
kardus snap rm dev pre-edit --json         # clean up when done
```

- `kardus run dev -w packages/api -- go test ./...` runs in `/workspace/packages/api`.
  Do not wrap commands in `sh -c 'cd ... && ...'`.
- `kardus run --json` keeps the first and last half of each output stream up to
  `--max-output` bytes (default 256 KiB) and sets `"truncated": true` when it cut output.
- `kardus inspect` reports `drift.detected` when `kardus.yml` changed creation-time fields.
  Ask the user before `kardus up --recreate`: it replaces the container (it keeps
  `/workspace`).
- Snapshots use host disk until removed. `kardus rm <box> --snapshots` removes them with
  the box.
