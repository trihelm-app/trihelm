# Contributing to Trihelm

Trihelm is a self-hosted server control panel: a Rust agent plus a native Rune client.
Contributions are welcome — bug reports, docs, tests, UI polish and focused features.

## Ground rules

- Be respectful; see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Open an issue before large changes (new screens, protocol changes, privilege changes).
- Never post secrets, tokens, customer data or unredacted host logs in issues or PRs.
- Security issues go through [SECURITY.md](SECURITY.md), not public issues.

## Development setup

Prerequisites: Linux or Windows, Rust (root workspace pins `1.100.1`; the Rune client pins
`1.99.1`), and the system libraries listed in `.github/workflows/ci.yml`. For the web client
also install the wasm target and matching bindgen CLI:
`rustup +1.99.1 target add wasm32-unknown-unknown`,
`cargo +1.99.1 install wasm-bindgen-cli --version 0.2.130 --locked`.

```bash
# root workspace: agent, helper, protocol, modules, CLI
cargo +1.100.1 fmt --all --check
cargo +1.100.1 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.100.1 test --workspace --locked

# Rune client (separate workspace)
cd client
cargo +1.99.1 fmt --all --check
cargo +1.99.1 clippy --all-targets --locked -- -D warnings
cargo +1.99.1 test --locked
cargo +1.99.1 build --locked

# Rune web client (wasm32) and served bundle
cargo +1.99.1 clippy --lib --target wasm32-unknown-unknown --locked -- -D warnings
../.github/scripts/web-build.sh --out ../dist/web
```

The client exposes headless scenes for visual checks without a display:

```bash
./target/debug/trihelm --list-scenes
./target/debug/trihelm --snap /tmp/overview.png --scene overview --size 1280x800
./target/debug/trihelm --script demo.json --frames 24 --fps 24 --out /tmp/frames
# regenerate every tracked desktop/mobile snapshot (also available as the "Скриншоты" workflow)
./.github/scripts/capture-screenshots.sh docs/screenshots
```

When changing UI, regenerate snapshots and check both 1280×800 and 1080×720.

## Docker deployment checks

```bash
./.github/scripts/docker-smoke.sh
```

This builds `deploy/docker/Dockerfile` (including the Rune web bundle), initializes a throwaway
data directory, starts the agent, and verifies health, `/api/v1/info` capabilities, Docker
socket access, the TLS fingerprint and that `/` plus `/app_bg.wasm` serve the web client.
Compose syntax can be validated with:

```bash
docker compose -f deploy/docker/docker-compose.yml config
```

## Maintainers

Maintainers are listed on the repository profile and in the GitHub organization; the current
maintainer team owns merges, releases, security triage and repository settings.

- A maintainer reviews every pull request for correctness, tests, security-model impact and
  documentation; at least one maintainer approval is required before merge. Changes touching
  authentication, authorization, helper boundaries, TLS/update signing, release workflow or
  Docker privileges need a second maintainer review when more than one maintainer is active.
- Maintainers keep CI green, cut releases from `vX.Y.Z` tags using `docs/RELEASE.md`, rotate
  signing keys and secrets when needed, and keep `SECURITY.md`, `CHANGELOG.md` and
  `docs/ROADMAP.md` current.
- Security reports are handled privately per `SECURITY.md`; maintainers avoid disclosing
  details before a fix is released.
- Inactive maintainers (no review or repository activity for 90 days without notice) may be
  moved to emeritus status by the remaining maintainers. New maintainers are invited after a
  sustained record of reviewed contributions and are granted write access only after agreeing
  to this policy and the security model.
- Maintainer decisions are made by consensus where possible; if consensus is not reached, the
  maintainer team decides by majority and records the rationale in the relevant issue/PR.

## Pull requests

- Keep changes focused; describe what changed, why, and how you verified it.
- Add or update tests for behavior changes; include screenshots/GIFs for UI changes.
- Follow the existing visual system: neutral monochrome palette, Iconoir icons, visible text
  labels for non-obvious actions, motion from `client/src/motion.rs`, and reduced-motion
  support.
- Do not weaken the security model (TLS pinning for desktop, cookie/CSRF rules for web,
  step-up, file jail, helper separation) without an explicit design discussion.
- Update `CHANGELOG.md` under `Unreleased` for user-visible changes.
- By contributing you agree that your contribution is licensed under the MIT License.
