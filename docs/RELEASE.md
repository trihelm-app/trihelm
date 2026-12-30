# Release process and artifact verification

Releases are built by `.github/workflows/release.yml` on GitHub-hosted runners from a
`vX.Y.Z` tag (or run manually as a dry run). Every user-facing change is recorded in
`.github/CHANGELOG.md` first. Release tags set `TRIHELM_BUILD_VERSION` so the built agent,
web client and desktop client report the release version.

## Workflow triggers

- **Tag push `v*`** — builds all platforms, creates signed checksums and the signed client
  update manifest, and publishes a GitHub release only after every build, checksum and
  signature check passes.
- **Manual `workflow_dispatch`** — `dry_run` defaults to `true`: runs the same web, Linux,
  Windows, checksum, manifest and signing jobs with `version` (default `0.1.0-dev`) and
  `notes`, uploads the `trihelm-release` artifact, and skips the GitHub release. If
  `TRIHELM_RELEASE_SIGNING_KEY` is not configured in a dry run, an ephemeral key is generated to
  exercise the signing path; the resulting signatures and manifest will not verify against the
  production key pinned in the client/agent.

The repository is public, so update downloads use unauthenticated GitHub release URLs and do
not require a token on the server or laptop.

## Required repository secrets

| Secret | Purpose | Required |
| --- | --- | --- |
| `TRIHELM_RELEASE_SIGNING_KEY` | 64 hex chars (32-byte Ed25519 seed) for `SHA256SUMS.sig` and `latest.json`; its public half must equal the pinned key `14056e5de55f7cde36bb1742180b302813fbd5446c3a267e05616d000c771a28` (also embedded in `trihelm-protocol`) | Yes for tagged releases; optional in dry runs |
| `WINDOWS_CERT_PFX_BASE64` | Base64-encoded Authenticode code-signing certificate (PFX) | Optional; without it Windows builds are unsigned (SmartScreen may warn) |
| `WINDOWS_CERT_PASSWORD` | Password for the PFX | When the certificate is set |

The release scripts refuse to sign when the supplied Ed25519 key's public half does not match
the pinned public key. Never commit keys; rotate by generating a new key, updating the pinned
public key in `crates/protocol/src/update.rs`, `.github/scripts/sign-release.sh`,
`.github/scripts/make-update.sh` and this document in one reviewed change, then re-issuing an
update manifest signed with the new key.

## Artifacts

| File | Contents |
| --- | --- |
| `trihelm-server-linux-x64.tar.gz` | `trihelm-agent`, `trihelm-helper`, `trihelmctl`, web bundle, systemd units, `install.sh`, sample config, README/CHANGELOG/SECURITY/RUNBOOK/DEPLOYMENT docs |
| `trihelm-windows-x64.zip` | portable `trihelm.exe` (static CRT), `README.txt`, `README.md`, `LICENSE`, `CHANGELOG.md` |
| `trihelm-setup-x64.exe` | per-user Inno Setup installer (installs to `%LOCALAPPDATA%\Programs\Trihelm`, no admin rights, Start Menu shortcut and optional desktop shortcut) |
| `trihelm-<version>.exe` | raw client executable used by the built-in one-click updater |
| `trihelm-web.tar.gz` | standalone Rune wasm bundle (`index.html`, `app.js`, `app_bg.wasm`, gzip siblings, `favicon.svg`) |
| `latest.json` | signed client update manifest served by the agent at `/updates/latest.json` |
| `SHA256SUMS` | SHA-256 checksums for the release files |
| `SHA256SUMS.sig` | Ed25519 signature (128 lowercase hex chars) over the exact bytes of `SHA256SUMS` |

## Verifying a release

```bash
# 1. Checksums
sha256sum -c SHA256SUMS

# 2. Signature of the checksum file (public key pinned in the protocol crate)
cargo +1.100.1 run --locked -q -p trihelm-client-core --example update_tool -- \
  verify-bytes SHA256SUMS SHA256SUMS.sig \
  14056e5de55f7cde36bb1742180b302813fbd5446c3a267e05616d000c771a28

# 3. Signature of the client update manifest
cargo +1.100.1 run --locked -q -p trihelm-client-core --example update_tool -- \
  verify latest.json \
  14056e5de55f7cde36bb1742180b302813fbd5446c3a267e05616d000c771a28
```

On Windows:

```powershell
Get-FileHash .\trihelm-setup-x64.exe -Algorithm SHA256
Get-AuthenticodeSignature .\trihelm-setup-x64.exe | Format-List Status, SignerCertificate
```

The portable zip and `trihelm-<version>.exe` are covered by `SHA256SUMS`/`SHA256SUMS.sig`;
the update manifest is signed separately. Windows executables and the installer are
Authenticode-signed when the certificate secrets are configured and unsigned otherwise.

## Reproducible builds

- Toolchains are pinned: root workspace Rust `1.100.1` (`rust-toolchain.toml`), client/web
  Rust `1.99.1`, Rune git revision
  `ece16e5f21ec69cf46cdf1d7c879a7df22491d45` (`client/Cargo.toml`), `wasm-bindgen-cli`
  `0.2.130`, and `Cargo.lock` is built with `--locked`.
- `SOURCE_DATE_EPOCH` is derived from the tagged commit timestamp.
- Linux and web builds remap source/runner paths (`--remap-path-prefix`) so build directories do
  not leak into binaries.
- Archives are written by `.github/scripts/release_archive.py`: sorted entries, fixed timestamps
  (`SOURCE_DATE_EPOCH`/1980-01-01 for zip), normalized ownership, 0755/0644 permissions, no
  symlinks, fixed gzip header (`filename=""`, `mtime=EPOCH`).
- Docker images pin Debian base images and the Docker CLI image by digest
  (`deploy/docker/Dockerfile`, `deploy/e2e/agent.Dockerfile`).

Rebuilding the same tag with the same runner images and tool versions produces identical
archives up to the signed Windows binaries: Authenticode timestamp countersignatures and
signature padding change executable bytes by design. Compare unsigned build artifacts or verify
`SHA256SUMS.sig` for published releases. GitHub-hosted runner images receive periodic updates;
for strict byte-for-byte reproduction pin the runner image or build from the same container
digests/toolchains.

To test the packaging/signing path locally without GitHub:

```bash
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
# after staging the artifacts in release/
(cd release && LC_ALL=C sha256sum *.tar.gz *.zip *.exe latest.json | LC_ALL=C sort -k2 > SHA256SUMS)
./.github/scripts/sign-release.sh release/SHA256SUMS --dry-run
(cd release && sha256sum -c SHA256SUMS)
```

## Upgrade paths

- **One-click built-in updates (systemd installs).** Installs created before the updater
  helper operation/unit hardening existed need one manual `deploy/scripts/install.sh` run;
  all later releases update in place. The desktop client checks
  `updates.check` on startup and after login; the agent fetches `latest.json` from
  `https://github.com/<github_repo>/releases/latest/download/latest.json`, verifies its pinned
  Ed25519 signature, downloads the matching client `.exe` and serves both from `/updates/`.
  «Обновить всё и перезапустить» installs the verified server tarball through
  `trihelm-helper`, which checks `SHA256SUMS.sig` again, extracts safely, replaces
  agent/helper/ctl/web under `/opt/trihelm` with backups, restarts the services and rolls back
  if `/health` or the helper fails; the desktop client then replaces its own executable and
  restarts. The manifest's client package is the Windows executable, so Windows desktop builds
  self-update; Linux desktop builds (used for UI checks) update the server only. Web clients
  can update the server from Settings and reconnect after the restart.
  Configure `[updates] github_repo = "trihelm-app/trihelm"` and `dir` in `trihelm.toml`
  (the repository defaults to upstream when omitted). Docker safe-profile installs update by
  pulling a new image (the helper is not available inside the container).
- **Agent / host install (manual)**: download the new server tarball, run
  `deploy/scripts/install.sh` (atomic binary replacement with `.bak` rollback, systemd restart
  and `/health` check), or use Ansible. Configuration and SQLite state migrate in place;
  legacy Panel paths are still migrated on first use.
- **Docker**: pull/build the new image and `docker compose up -d`; the `trihelm-data` volume is
  preserved. Back up `/var/lib/trihelm` (including `master.key`) before major upgrades.
- **Desktop client (manual manifest)**: `.github/scripts/make-update.sh` can still assemble
  and sign a `latest.json` into a local updates directory for offline/lab use; the client
  verifies Ed25519, SHA-256 and size before replacing the executable, with rollback on failure.
  Portable and installer builds can also be upgraded in place; the installer preserves
  `%APPDATA%\Trihelm` and Credential Manager entries.

## Release checklist

1. CI is green on Linux, Windows, web/wasm, Docker E2E and Docker smoke.
2. `.github/CHANGELOG.md` has the release notes under the new version; `docs/ROADMAP.md` gates are met.
3. Secret `TRIHELM_RELEASE_SIGNING_KEY` is configured for the repository; Windows
   Authenticode secrets are optional.
4. Run the Release workflow with `dry_run: true` and inspect the `trihelm-release` artifact
   (including `latest.json` and `trihelm-<version>.exe`).
5. Tag `vX.Y.Z` and push the tag; verify the published assets with the commands above.
6. Smoke-check the update flow from a client (check → «Обновить всё и перезапустить») and the
   server tarball / installer.
