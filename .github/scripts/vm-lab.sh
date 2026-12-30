#!/usr/bin/env bash
# Multi-VM Trihelm lab: Debian 13 agent VM + Windows 11 client VM (QEMU/KVM in Docker).
# Runtime state (disks, SSH keys, credentials) lives in $TRIHELM_VM_DIR outside the repo.
# Default is /var/lib/trihelm-lab: lab disks and secrets stay outside the repository and home directories.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VM_DIR="${TRIHELM_VM_DIR:-/var/lib/trihelm-lab}"
PASSWORD_FILE="$VM_DIR/lab-password"
PASSWORD=""
LINUX_PORT="${TRIHELM_LINUX_SSH_PORT:-22022}"
LINUX_KEY="$VM_DIR/ssh/id_ed25519"
KNOWN_HOSTS="$VM_DIR/ssh/known_hosts"
COMPOSE=(docker compose -f "$ROOT/deploy/vms/docker-compose.yml")

load_password() {
  if [ -n "${TRIHELM_LAB_PASSWORD:-}" ]; then
    PASSWORD="$TRIHELM_LAB_PASSWORD"
  elif [ -f "$PASSWORD_FILE" ]; then
    PASSWORD="$(cat "$PASSWORD_FILE")"
  else
    PASSWORD=""
  fi
  if [ -n "$PASSWORD" ]; then
    export TRIHELM_LAB_PASSWORD="$PASSWORD"
  fi
}

ensure_password() {
  load_password
  if [ -z "$PASSWORD" ]; then
    PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
    (umask 077; printf '%s\n' "$PASSWORD" > "$PASSWORD_FILE")
    export TRIHELM_LAB_PASSWORD="$PASSWORD"
  fi
  if [ -z "$PASSWORD" ] || [ "${#PASSWORD}" -lt 12 ] || [[ "$PASSWORD" == *$'\n'* ]] || [[ "$PASSWORD" == *$'\r'* ]]; then
    echo "некорректный пароль лаборатории: задайте TRIHELM_LAB_PASSWORD длиной не менее 12 символов без переводов строк" >&2
    exit 1
  fi
}

export TRIHELM_VM_DIR="$VM_DIR"
load_password

# Pinned Debian 13 genericcloud release 20261217-2695 and its official SHA512.
DEBIAN_IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2"
DEBIAN_IMAGE_SHA512="95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42"

usage() {
  cat >&2 <<'EOF'
usage: .github/scripts/vm-lab.sh <command>
  up                 prepare runtime dirs/keys and start both VMs
  install-agent      install/update trihelm-agent in the Debian VM (uses target/release)
  provision-linux    install Docker in the Debian VM and create lab containers/unit/files
  setup-win          copy trihelm.exe + GUI helper into the Windows VM and register the task
  down               power off both VMs gracefully (keeps their disks)
  status             containers, SSH ports, agent fingerprint
  creds              print lab URL, fingerprint, password and TOTP secret
  linux-ssh [cmd]    SSH into the Debian agent VM (or run a command)
  win <args...>      delegate to .github/scripts/vm-win.sh (ssh, put, get, ps, gui, shot, screen)
  probe              build trihelm-lab-probe if needed and run it against the Debian VM
  fingerprint        print the agent TLS fingerprint
EOF
  exit 2
}

linux_ssh() {
  ssh -i "$LINUX_KEY" -p "$LINUX_PORT" \
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN_HOSTS" \
    -o IdentitiesOnly=yes \
    -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=8 \
    admin@127.0.0.1 "$@"
}

linux_run_script() {
  local script="$1" b64
  b64="$(printf '%s\n' "$script" | base64 -w0)"
  linux_ssh "bash -c 'echo $b64 | base64 -d | bash'"
}

linux_sudo_script() {
  local script="$1" b64
  b64="$(printf '%s\n' "$script" | base64 -w0)"
  # The OS password goes over stdin to sudo, never in SSH argv.
  printf '%s\n' "$PASSWORD" | linux_ssh \
    "sudo -S -p '' env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l bash -c 'echo $b64 | base64 -d | bash'"
}

remove_known_host() {
  local hostport="$1"
  [ -f "$KNOWN_HOSTS" ] || return 0
  ssh-keygen -R "$hostport" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || true
  rm -f "$KNOWN_HOSTS.old"
}

render_user_data() {
  python3 - "$ROOT/deploy/vms/linux/user-data.tmpl" "$LINUX_KEY.pub" "$VM_DIR/linux/user-data" \
    3<<<"$PASSWORD" <<'PY'
import json
import os
import sys

tmpl_path, pub_path, out_path = sys.argv[1:4]
with os.fdopen(3, encoding="utf-8") as fh:
    password = fh.read().rstrip("\r\n")
with open(tmpl_path, encoding="utf-8") as fh:
    text = fh.read()
with open(pub_path, encoding="utf-8") as fh:
    pubkey = fh.read().strip()
if not pubkey or "\n" in pubkey or "\r" in pubkey:
    raise SystemExit("invalid SSH public key")
if not password or any(ch in password for ch in "\r\n"):
    raise SystemExit("invalid lab password")
text = text.replace("__SSH_PUBKEY__", json.dumps(pubkey))
text = text.replace("__PASSWORD__", json.dumps(password))
tmp_path = out_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as fh:
    fh.write(text)
os.chmod(tmp_path, 0o600)
os.replace(tmp_path, out_path)
PY
}

prepare() {
  umask 077
  if [ ! -d "$VM_DIR" ]; then
    mkdir -p "$VM_DIR" 2>/dev/null || {
      echo "Каталог стенда $VM_DIR не создан. Подготовьте его заранее: sudo install -d -m 0700 -o admin -g admin '$VM_DIR'" >&2
      exit 1
    }
  fi
  chmod 700 "$VM_DIR" 2>/dev/null || true
  mkdir -p "$VM_DIR"/{ssh,linux,windows,oem,shared,logs,artifacts}
  ensure_password

  local fresh_key=0 fresh_linux=0 fresh_windows=0
  if [ ! -f "$LINUX_KEY" ]; then
    if [ -f "$VM_DIR/linux/disk.qcow2" ] || [ -n "$(ls -A "$VM_DIR/windows" 2>/dev/null || true)" ]; then
      echo "Нет ключа стенда $LINUX_KEY, но диски VM уже существуют: новый ключ не будет внедрён в cloud-init/Windows." >&2
      echo "Восстановите $LINUX_KEY из резервной копии или удалите диски ($VM_DIR/linux/disk.qcow2 и содержимое $VM_DIR/windows) и повторите." >&2
      exit 1
    fi
    ssh-keygen -q -t ed25519 -N '' -f "$LINUX_KEY" -C trihelm-lab
    fresh_key=1
  fi
  if [ "$fresh_key" = 1 ] || [ ! -f "$VM_DIR/linux/disk.qcow2" ]; then
    fresh_linux=1
  fi
  if [ "$fresh_key" = 1 ] || [ -z "$(ls -A "$VM_DIR/windows" 2>/dev/null || true)" ]; then
    fresh_windows=1
  fi
  if [ "$fresh_linux" = 1 ]; then
    remove_known_host "[127.0.0.1]:$LINUX_PORT"
  fi
  if [ "$fresh_windows" = 1 ]; then
    remove_known_host "[127.0.0.1]:2233"
  fi

  if [ ! -f "$VM_DIR/linux/base.qcow2" ]; then
    echo "Downloading Debian 13 genericcloud 20261217-2695..." >&2
    local tmp="$VM_DIR/linux/base.qcow2.tmp"
    curl -fL --retry 3 -o "$tmp" "$DEBIAN_IMAGE_URL" || { rm -f "$tmp"; exit 1; }
    if ! printf '%s  %s\n' "$DEBIAN_IMAGE_SHA512" "$tmp" | sha512sum -c -; then
      rm -f "$tmp"
      echo "Неверная контрольная сумма Debian cloud image" >&2
      exit 1
    fi
    mv "$tmp" "$VM_DIR/linux/base.qcow2"
  fi
  if [ ! -f "$VM_DIR/linux/user-data" ] || [ "$fresh_linux" = 1 ]; then
    render_user_data
  fi
  [ -f "$VM_DIR/linux/meta-data" ] || cp "$ROOT/deploy/vms/linux/meta-data" "$VM_DIR/linux/meta-data"
  cp "$ROOT/deploy/vms/windows/oem/install.bat" "$ROOT/deploy/vms/windows/oem/setup.ps1" "$VM_DIR/oem/"
  printf '%s\n' "$PASSWORD" > "$VM_DIR/oem/password.txt"
  chmod 600 "$VM_DIR/oem/password.txt"
  cp "$LINUX_KEY.pub" "$VM_DIR/oem/ssh-admin.pub"
  chmod 644 "$VM_DIR/oem/install.bat" "$VM_DIR/oem/setup.ps1" "$VM_DIR/oem/ssh-admin.pub"
}

agent_initialized() {
  linux_ssh 'trihelm-agent status' 2>/dev/null | grep -q '"initialized": true'
}

install_agent() {
  if [ ! -x "$ROOT/target/release/trihelm-agent" ] || [ ! -x "$ROOT/target/release/trihelm-helper" ] || [ ! -x "$ROOT/target/release/trihelmctl" ]; then
    echo "build first: cargo build --release -p trihelm-agent -p trihelm-helper -p trihelmctl" >&2
    exit 1
  fi
  tar -C "$ROOT" -czf - target/release/trihelm-agent target/release/trihelm-helper target/release/trihelmctl \
    deploy/trihelm.toml deploy/systemd/trihelm-agent.service \
    deploy/systemd/trihelm-helper.service deploy/systemd/trihelm-helper.socket \
    deploy/scripts/install.sh |
    linux_ssh 'mkdir -p /home/admin/trihelm-deploy && tar -xzf - -C /home/admin/trihelm-deploy'
  printf '%s\n' "$PASSWORD" | linux_ssh "sudo -S -p '' env TRIHELM_SKIP_BUILD=1 TRIHELM_BINARY=/home/admin/trihelm-deploy/target/release/trihelm-agent TRIHELM_HELPER_BINARY=/home/admin/trihelm-deploy/target/release/trihelm-helper TRIHELM_CTL_BINARY=/home/admin/trihelm-deploy/target/release/trihelmctl bash /home/admin/trihelm-deploy/deploy/scripts/install.sh"
  if ! agent_initialized; then
    printf '%s\n' "$PASSWORD" | linux_ssh 'env -u TRIHELM_PASSWORD trihelm-agent init' > "$VM_DIR/linux/init.txt"
    chmod 600 "$VM_DIR/linux/init.txt"
  fi
  printf '%s\n' "$PASSWORD" | linux_ssh "sudo -S -p '' systemctl restart trihelm-agent"
  linux_ssh 'systemctl is-active trihelm-agent; systemctl is-active trihelm-helper.socket; trihelm-agent fingerprint'
}

provision_linux() {
  linux_sudo_script "$(cat <<'EOS'
set -euo pipefail
if ! id admin >/dev/null 2>&1; then
  echo "пользователь admin не найден в VM" >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  apt-get update
  env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y docker.io
fi
systemctl enable --now docker
changed=0
if ! id -nG admin | tr ' ' '\n' | grep -qx docker; then
  usermod -aG docker admin
  changed=1
fi
if [ ! -e /var/lib/systemd/linger/admin ]; then
  loginctl enable-linger admin
fi
if [ "$changed" = 1 ] && systemctl cat trihelm-agent.service >/dev/null 2>&1; then
  systemctl restart trihelm-agent.service
  for _ in $(seq 1 20); do
    if systemctl is-active --quiet trihelm-agent.service; then break; fi
    sleep 0.5
  done
  systemctl is-active --quiet trihelm-agent.service
fi
EOS
)"
  linux_run_script "$(cat <<'EOS'
set -euo pipefail
if ! id -nG admin | tr ' ' '\n' | grep -qx docker; then
  echo "admin не в группе docker; перезапустите provision-linux" >&2
  exit 1
fi
for _ in $(seq 1 30); do
  if docker info >/dev/null 2>&1; then break; fi
  sleep 1
done
docker info >/dev/null
ensure_running() {
  local name="$1"
  if ! docker container inspect "$name" >/dev/null 2>&1; then
    return 1
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$name")" != "true" ]; then
    docker start "$name" >/dev/null
  fi
  return 0
}
if ! ensure_running trihelm-demo; then
  docker run -d --name trihelm-demo --restart unless-stopped debian:bookworm-slim \
    sh -c 'i=0; while true; do i=$((i+1)); echo "trihelm demo tick $i"; sleep 2; done' >/dev/null
fi
if ! ensure_running trihelm-idle; then
  docker run -d --name trihelm-idle --restart unless-stopped debian:bookworm-slim sleep 3600 >/dev/null
fi
if ! docker container inspect trihelm-once >/dev/null 2>&1; then
  docker run --name trihelm-once debian:bookworm-slim sh -c 'echo "trihelm once"; exit 0' >/dev/null
fi
printf 'hello from the Linux lab VM\n' > /home/admin/trihelm-lab-note.txt
printf 'delete me\n' > /home/admin/trihelm-lab-delete-me.txt
mkdir -p /home/admin/.config/systemd/user
cat > /home/admin/.config/systemd/user/trihelm-test.service <<'UNIT'
[Unit]
Description=Trihelm lab test service

[Service]
Type=simple
ExecStart=/bin/sh -c 'while true; do echo "trihelm-test-tick"; sleep 5; done'
Restart=always
RestartSec=1

[Install]
WantedBy=default.target
UNIT
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
for _ in $(seq 1 40); do
  [ -S "$XDG_RUNTIME_DIR/bus" ] && break
  sleep 0.5
done
if [ ! -S "$XDG_RUNTIME_DIR/bus" ]; then
  echo "user systemd bus not available in $XDG_RUNTIME_DIR" >&2
  exit 1
fi
systemctl --user daemon-reload
systemctl --user enable trihelm-test.service
systemctl --user restart trihelm-test.service
for _ in $(seq 1 20); do
  if systemctl --user is-active --quiet trihelm-test.service; then break; fi
  sleep 0.5
done
systemctl --user is-active --quiet trihelm-test.service
EOS
)"
  echo "provisioned: Docker, trihelm-demo/trihelm-idle/trihelm-once, trihelm-test.service, lab files"
  ensure_probe_built
}

setup_win() {
  "$ROOT/.github/scripts/vm-win.sh" ssh 'powershell -NoProfile -Command "New-Item -ItemType Directory -Force -Path C:\TrihelmLab | Out-Null"'
  "$ROOT/.github/scripts/vm-win.sh" put "$ROOT/client/target/x86_64-pc-windows-msvc/release/trihelm.exe" 'C:/TrihelmLab/trihelm.exe'
  "$ROOT/.github/scripts/vm-win.sh" put "$ROOT/deploy/vms/windows/gui-agent.ps1" 'C:/TrihelmLab/gui-agent.ps1'
  "$ROOT/.github/scripts/vm-win.sh" ps "$ROOT/deploy/vms/windows/install-gui.ps1"
}

fingerprint() {
  linux_ssh 'trihelm-agent fingerprint'
}

ensure_probe_built() {
  if [ ! -x "$ROOT/target/release/trihelm-lab-probe" ]; then
    (cd "$ROOT" && cargo build --release --locked -p trihelm-testkit --bin trihelm-lab-probe)
  fi
}

command="${1:-}"
shift || true
case "$command" in
  up)
    prepare
    "${COMPOSE[@]}" up -d --build
    echo "next: ./.github/scripts/vm-lab.sh install-agent (when SSH is up), then provision-linux, probe, setup-win"
    ;;
  install-agent)
    install_agent
    ;;
  provision-linux)
    provision_linux
    ;;
  setup-win)
    setup_win
    ;;
  down)
    printf '%s\n' "$PASSWORD" | linux_ssh "sudo -S -p '' systemctl poweroff" 2>/dev/null || true
    TRIHELM_WIN_SSH_PORT=2233 "$ROOT/.github/scripts/vm-win.sh" ssh 'shutdown /s /t 0' 2>/dev/null || true
    for _ in $(seq 1 90); do
      alive=0
      for c in trihelm-vm-linux trihelm-vm-windows; do
        if [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null || echo false)" = "true" ]; then
          alive=1
        fi
      done
      [ "$alive" -eq 0 ] && break
      sleep 1
    done
    "${COMPOSE[@]}" stop
    ;;
  status)
    docker ps -a --filter name=trihelm-vm --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    for p in "$LINUX_PORT" 2233 8017; do
      if timeout 2 bash -c "cat < /dev/null > /dev/tcp/127.0.0.1/$p" 2>/dev/null; then
        echo "port $p: open"
      else
        echo "port $p: closed"
      fi
    done
    fingerprint 2>/dev/null || echo "linux agent: not reachable yet"
    ;;
  creds)
    echo "server:      https://127.0.0.1:19444"
    echo "fingerprint: $(fingerprint 2>/dev/null || echo unavailable)"
    echo "password:    $PASSWORD"
    if [ -f "$VM_DIR/linux/init.txt" ]; then
      grep -E '^TOTP secret:' "$VM_DIR/linux/init.txt" || true
      echo "init output: $VM_DIR/linux/init.txt"
    else
      echo "init output: not saved yet ($VM_DIR/linux/init.txt)"
    fi
    ;;
  linux-ssh)
    linux_ssh "$@"
    ;;
  win)
    "$ROOT/.github/scripts/vm-win.sh" "$@"
    ;;
  fingerprint)
    fingerprint
    ;;
  probe)
    ensure_probe_built
    PIN="$(fingerprint)"
    SECRET_FILE="$VM_DIR/linux/init.txt"
    [ -f "$SECRET_FILE" ] || { echo "missing $SECRET_FILE; run install-agent first" >&2; exit 1; }
    SECRET="$(grep '^TOTP secret:' "$SECRET_FILE" | awk '{print $3}' || true)"
    [ -n "$SECRET" ] || { echo "TOTP secret not found in $SECRET_FILE" >&2; exit 1; }
    TRIHELM_URL="https://127.0.0.1:19444" TRIHELM_PIN="$PIN" \
      TRIHELM_PASSWORD="$PASSWORD" TRIHELM_TOTP_SECRET="$SECRET" \
      "$ROOT/target/release/trihelm-lab-probe"
    ;;
  *)
    usage
    ;;
esac
