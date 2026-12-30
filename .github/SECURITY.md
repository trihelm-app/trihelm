# Security Policy

Trihelm manages servers, containers, files, terminals and firewall rules. Security reports are
taken seriously; please do not open a public issue for a vulnerability.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on the repository (**Security → Report a
vulnerability**). If that is unavailable, contact the maintainer listed on the repository
profile. Include:

- affected version/commit and deployment mode (systemd or Docker safe profile);
- minimal reproduction and observed impact;
- whether secrets, host access or authentication boundaries are involved.

Do not include real passwords, TOTP secrets, tokens, private keys or production host data.
Use a disposable environment or redact values.

## Scope and security model

In scope:

- authentication, TOTP/recovery codes, pairing, device revocation, token storage and step-up;
- TLS certificate pinning (desktop) and the update signature/SHA-256 verification path;
- web client transport and static bundle: HTTPS/browser trust model, HttpOnly cookie
  sessions, `X-Trihelm-Web` CSRF guard, cookie path scoping, static path traversal and framing
  protections;
- privilege separation between `trihelm-agent` (unprivileged) and `trihelm-helper` (root,
  typed operations through `/run/trihelm/helper.sock`, `SO_PEERCRED`, no shell);
- file jail, symlink escapes, trash/overwrite transactions and dangerous file operations;
- terminal/SSH command handling and argument injection;
- firewall ruleset ownership checks, protected ports and confirm-to-keep rollback;
- Docker deployment defaults and capability/privilege boundaries.

The Docker **safe profile** intentionally exposes Docker socket access (root-equivalent over
the Docker API) and mounted file roots; that is the documented feature set, not a
vulnerability. Reports that require mounting the host root, passing `--privileged` or
handing out the owner password are out of scope unless Trihelm grants more access than
documented.

## Threat model

**Assets:** the owner password and TOTP seed, recovery codes, device sessions/refresh tokens,
`master.key` (encrypts/authenticates stored secrets and tokens), TLS private key, the update
signing key, host data reachable through files/terminal/Docker, firewall rules and audit logs.

**Trust boundaries:**

- Browser/desktop/CLI are untrusted clients; every API/RPC call is authenticated and
  authorized on the agent. Capabilities only hide UI, they are not an authorization boundary.
- The unprivileged agent process (User=admin) holds the network-facing attack surface. Root
  operations cross a typed Unix-socket boundary to `trihelm-helper`, which validates requests
  and checks peer credentials; it never evaluates shell strings.
- The reverse proxy/ACME terminator is part of the web trust path. It must forward only to the
  TLS listener or loopback `loopback_bind`, preserve the `X-Trihelm-Web` header, and protect
  `/api` from caching. TLS termination at the proxy means browser cookies and API traffic rely
  on that proxy's certificate and access controls.
- Filesystem operations are constrained to `[files] roots` with canonicalization and symlink
  rejection. Docker socket access in the safe profile is intentionally root-equivalent over the
  Docker API; anyone with an authenticated owner session or access to the socket has host-level
  power through Docker.
- The terminal is a real login shell as `admin` with sudo: it is an administrative feature, not
  a sandbox. Audit records do not capture raw terminal input or secrets.

**Attacker capabilities considered:** unauthenticated network clients (must be defeated by
Argon2id, mandatory TOTP, rate limiting/lockout, TLS and loopback scoping); authenticated
non-owner/limited sessions (permissions, step-up TOTP for destructive/privileged actions, device
revocation); malicious web content in another origin (no CORS, SameSite=Strict HttpOnly cookies,
`X-Trihelm-Web` header requirement); compromised update feed (Ed25519 manifest signature +
SHA-256 verification in the desktop client); tampered release downloads (signed checksums,
Authenticode signing when secrets are configured, reproducible builds from pinned toolchains).
Out of scope: a compromised host/kernel, a stolen owner password plus TOTP, a compromised
browser profile, or a malicious reverse proxy intentionally configured by the operator.

**Residual risks to document/accept:** the optional plain HTTP `loopback_bind` listener is only
safe on loopback; a self-signed browser certificate requires accepting a warning or adding a
local trust anchor (prefer ACME/reverse proxy); `master.key` and SQLite backups are as sensitive
as host access and must be protected (0600, never copied to shared folders); Docker socket
access is root-equivalent; the update/release Ed25519 key must stay offline/CI-secret and
rotated together with the pinned public key if exposed.

## Supply chain and dependency review

- Root toolchain `1.100.1`, client/web toolchain `1.99.1`, Rune rev
  `ece16e5f21ec69cf46cdf1d7c879a7df22491d45` (`client/Cargo.toml`), `wasm-bindgen-cli 0.2.130`
  and `Cargo.lock` are pinned; CI builds with `--locked`.
- GitHub Actions are pinned to commit SHAs, workflows use least-privilege `permissions`, no
  secrets are exposed to pull requests/forks, and release signing keys are only injected into
  the release workflow (see `docs/RELEASE.md`).
- Docker base images and the Docker CLI image are pinned by digest.
- `cargo audit` against the RustSec advisory database was run on both lockfiles during the
  pre-release security review: no vulnerabilities were reported. Three `unmaintained` warnings
  remain for transitive Linux keyring crates (`zbus_names`, `zvariant`, `zvariant_derive` via
  `keyring`/`secret-service`); no fixed upgrade is available upstream yet. Windows desktop
  tokens use the OS Credential Manager and do not use this path. Re-run the audit before each
  release (`cargo audit -f Cargo.lock` and inside `client/`).

## Hardening checklist for operators

1. Change the initial password, store recovery codes offline, and never reuse the lab password.
2. Prefer a browser-trusted certificate (Caddy/nginx + ACME) for the web UI; keep `9443` on LAN
   and bind any reverse proxy upstream to loopback.
3. Restrict `[files] roots` to the directories the owner actually needs; do not mount host root
   or `/var/lib/trihelm` into the Docker container.
4. Back up `/var/lib/trihelm` (`trihelm.db`, `master.key`, `tls/`, `ssh_profiles.json`,
   `firewall.json`) with 0600/0700 permissions and test restore; never share `master.key`.
5. Verify release `SHA256SUMS` and `SHA256SUMS.sig` (and Authenticode on Windows) before
   installing; keep the update signing key only in CI secrets/offline storage.
6. Keep `loopback_bind` disabled unless a local tunnel/proxy needs it; never publish it on
   `0.0.0.0`. Review audit logs and revoke lost devices. Use step-up TOTP for destructive and
   system-scope operations.

## Supported versions

Trihelm is pre-release. Until the first stable release is tagged, only the latest commit on the
default branch receives security fixes. After a stable release, the latest stable minor release
and the previous minor release receive security fixes; older versions are unsupported and
should be upgraded.

## Disclosure

We aim to acknowledge a report within 72 hours, agree on a disclosure timeline, and credit
reporters unless they prefer anonymity. Please give us a reasonable window to ship a fix
before publishing details. Maintainers coordinate fixes privately and publish a security
advisory with the release notes and `CHANGELOG.md` entry after a fix is available.
