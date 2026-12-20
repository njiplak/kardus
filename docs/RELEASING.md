# Release Procedure

This procedure publishes signed, reproducible Kardus binaries with GoReleaser (`.goreleaser.yaml`) and the `release` workflow.

## 1. One-Time Signing Key Setup

The CLI checks the `minisign` signature of each host agent binary before it uploads the binary to a host (see [04-cli-and-host-protocol.md](04-cli-and-host-protocol.md) section 3.1).
Release builds embed the public key and the release download URL with `-ldflags`, so the key pair must exist before the first release.

1. Install `minisign` on a trusted workstation.
2. Run `minisign -G -W -p kardus.pub -s kardus.key` to create a key pair without a password.
3. Store the full content of `kardus.key` as the repository secret `MINISIGN_SECRET_KEY`.
4. Store the second line of `kardus.pub` (the base64 public key) as the repository variable `KARDUS_MINISIGN_PUBLIC_KEY`.
5. Move `kardus.key` to offline storage. Never commit it (`.gitignore` excludes `*.key`).

## 2. Publish a Release

1. Make sure the `ci` workflow passes on `main`.
2. Create an annotated tag, for example `git tag -a v0.1.0 -m "v0.1.0"`.
3. Push the tag with `git push origin v0.1.0`.
4. Wait for the `release` workflow. It builds, signs, and verifies every artifact before it finishes.

Each release contains these artifacts:

| Artifact | Purpose |
| :--- | :--- |
| `kardus_<version>_<os>_<arch>.tar.gz` | Workstation CLI and `kardus-mcp`, plus the docs and the manifest JSON Schemas. |
| `kardus-linux-<arch>` | Raw static host agent binary. The CLI downloads it from `<release>/v<version>/` during push-bootstrap. |
| `checksums.txt` | SHA-256 checksums of all artifacts. |
| `*.minisig` | `minisign` signature of each artifact above. |

## 3. Reproducible Builds

Every binary uses `CGO_ENABLED=0`, `-trimpath`, and the commit timestamp instead of the build time.
Two builds of the same tag with the same Go release produce identical bytes.
The `release-config` job in the `ci` workflow builds a snapshot twice and fails when any checksum differs.

To check a published release yourself:

1. Check out the release tag.
2. Install the Go release named in the release notes.
3. Set `KARDUS_MINISIGN_PUBLIC_KEY` and `KARDUS_RELEASE_BASE_URL` to the values of the release workflow.
4. Run `goreleaser build --clean --skip=before`.
5. Compare the SHA-256 checksums of `dist/` with `checksums.txt`.
