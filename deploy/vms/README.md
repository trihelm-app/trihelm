# Trihelm VM lab

Two real QEMU/KVM machines for end-to-end checks of the Windows client against a
Debian 13 agent, isolated from the host:

- **trihelm-vm-linux**: Debian 13 genericcloud (cloud-init, 4 vCPU, 4 GiB RAM, 24 GiB disk).
  The base image is pinned to the official release `20261217-2695` and verified
  against its SHA512 checksum before use. The real `trihelm-agent` and `trihelm-helper`
  are installed with `deploy/scripts/install.sh`; the agent runs as a systemd unit
  (`User=admin`), the helper is socket-activated (`/run/trihelm/helper.sock`), and
  Docker is installed inside the guest by `provision-linux`. Published on loopback at
  `127.0.0.1:19444` (guest `9443`), SSH on `127.0.0.1:22022`
  (key `$TRIHELM_VM_DIR/ssh/id_ed25519`).
- **trihelm-vm-windows**: Windows 11 LTSC Evaluation (`dockurr/windows` pinned to
  `6.06` by digest, 6 vCPU, 6 GiB RAM, 64 GiB growable disk). noVNC is on
  `127.0.0.1:8017`, SSH on `127.0.0.1:2233`, RDP on `127.0.0.1:13399`. User `admin`,
  password from `TRIHELM_LAB_PASSWORD` (generated on first `up` into
  `$TRIHELM_VM_DIR/lab-password`, mode `0600`; override with the environment variable).
  `deploy/vms/windows/oem/setup.ps1` runs fail-closed, enables auto-logon, installs
  and verifies OpenSSH Server, installs the lab SSH public key, opens the RDP
  firewall rule for TCP 3389, and removes `C:\OEM\password.txt` after use.

Runtime state (disk images, cloud-init seed, Windows data disk, SSH keys,
password and TOTP output) lives in `TRIHELM_VM_DIR` (default `/var/lib/trihelm-lab`),
outside the repository. The lab directory should be owned by `admin` with mode `0700`; if
it does not exist yet, create it once with
`sudo install -d -m 0700 -o admin -g admin /var/lib/trihelm-lab`.

Lab-only tradeoffs: the Windows VM keeps a plaintext auto-logon password in the
registry (`DefaultPassword`), uses an evaluation license, and both VMs use the
generated lab password (`$TRIHELM_VM_DIR/lab-password`) unless `TRIHELM_LAB_PASSWORD` is overridden. The unattended
Windows installation ISO/files under `$TRIHELM_VM_DIR/windows` and the OEM folder
also contain lab credentials or account data; treat the whole lab directory as
sensitive. Use this stand only on an isolated lab network, never in production.

## Fresh start

Requirements: Docker, `/dev/kvm`, ~12 GiB free RAM, ~30 GiB free disk, Python 3 on
the host (for cloud-init rendering).

```bash
./.github/scripts/vm-lab.sh up              # prepare dirs/keys, download+verify image, start both VMs
# wait until SSH on 127.0.0.1:22022 is ready (Linux boot takes under a minute)
./.github/scripts/vm-lab.sh install-agent   # copy release agent, run install.sh in the VM, init, systemd
./.github/scripts/vm-lab.sh provision-linux # install Docker, create demo containers/unit/files for probe
./.github/scripts/vm-lab.sh probe           # build probe if needed, backend check over pinned HTTPS
# after Windows first logon (15-20 minutes on first boot):
./.github/scripts/vm-lab.sh setup-win       # copy trihelm.exe and GUI helper, register TrihelmGui task
./.github/scripts/vm-lab.sh status
./.github/scripts/vm-lab.sh fingerprint
```

`install-agent` initializes the account on first run (password over stdin) and
saves TOTP/recovery output to `$TRIHELM_VM_DIR/linux/init.txt` (0600). On first
`up` a random lab password is generated into `$TRIHELM_VM_DIR/lab-password` (0600;
`TRIHELM_LAB_PASSWORD` overrides it);
`$TRIHELM_VM_DIR/oem/password.txt`, `linux/user-data`, `linux/init.txt` and
`ssh/id_ed25519` are mode 0600. The OS password is never passed in SSH argv or
environment of remote commands: it goes over stdin to `sudo -S` and
`trihelm-agent init`. SSH uses `StrictHostKeyChecking=accept-new`,
`UserKnownHostsFile=$TRIHELM_VM_DIR/ssh/known_hosts` and `IdentitiesOnly=yes`;
stale entries are cleared when the lab key or VM disk is fresh.

`provision-linux` is idempotent: it installs `docker.io` when Docker is missing,
adds `admin` to the `docker` group (restarting `trihelm-agent` if membership
changed), creates `trihelm-demo` (loop with `trihelm demo tick` logs), `trihelm-idle`
(`sleep 3600`) and `trihelm-once` (one-shot), enables the user unit
`trihelm-test.service` via linger, and creates `/home/admin/trihelm-lab-note.txt`.
`probe` builds `target/release/trihelm-lab-probe` when the binary is missing; it
works only with its own temporary files and tracked trash ids and does not
require or delete global fixtures.

`down` powers off both guests over SSH and waits up to 90 seconds for the
containers to exit before `docker compose stop`.

## Windows automation

`.github/scripts/vm-win.sh` talks to the Windows VM over SSH:

```bash
./.github/scripts/vm-win.sh ps  script.ps1        # admin PowerShell over SSH
./.github/scripts/vm-win.sh gui script.ps1        # PowerShell in the interactive desktop session
./.github/scripts/vm-win.sh shot out.png script.ps1  # run script, capture the Trihelm client window
./.github/scripts/vm-lab.sh win screen out.png    # full desktop screenshot
```

`setup-win` copies `deploy/vms/windows/gui-agent.ps1` and registers the
`TrihelmGui` scheduled task at logon with `RunLevel Limited` (the desktop helper
does not need elevation). The helper derives the job id only from the
`run-<job>.flag` filename, validates `^[A-Za-z0-9._-]+$`, ignores flag content,
resolves the full path under `C:\TrihelmLab`, and runs only
`C:\TrihelmLab\cmd-<job>.ps1`. `.github/scripts/vm-win.sh gui` writes `cmd-<job>.ps1` and
`run-<job>.flag` and waits for `done-<job>.flag`.

The helper exposes PowerShell functions for GUI tests: `Start-Trihelm`, `Stop-Trihelm`,
`Click-Client x y`, `Clear-Field x y text`, `Send-Text`, `Send-Key`, `Shot-Client`,
`Shot-Screen`, `Window-List`. Trihelm is positioned with a 1280×800 client area at (8,31).

`trihelm-lab-probe` in `crates/testkit` is a backend smoke test against the real VM:
`./.github/scripts/vm-lab.sh probe`. It expects the test containers `trihelm-demo`, `trihelm-idle`,
`trihelm-once`, the user unit `trihelm-test.service`, and `trihelm-lab-note.txt` in
`/home/admin`; `provision-linux` creates all of them. The probe checks file
operations/trash/search only with its own temporary directories/files and tracked
trash ids, without emptying the shared trash or requiring a clean initial state;
it also checks `storage.disks.list`, container details/stats (no `Env`),
compose list/validation, network topology/routes/port inventory, `services.show`,
step-up gates and the helper system-action error path on a missing unit (without
restarting real services). `install-agent` copies both release binaries and the
helper units before running `install.sh`.

The Windows client is built with static CRT (`client/.cargo/config.toml`), so it
starts on a clean Windows 11 without the Visual C++ Redistributable.
