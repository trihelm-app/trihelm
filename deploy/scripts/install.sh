#!/usr/bin/env bash
# Install or update the Trihelm agent and privileged trihelm-helper on Debian 13.
# Run with sudo: sudo deploy/scripts/install.sh
# Optional env:
#   TRIHELM_BINARY=/path/to/trihelm-agent          use a prebuilt agent binary instead of building
#   TRIHELM_HELPER_BINARY=/path/to/trihelm-helper  use a prebuilt helper binary instead of building
#   TRIHELM_CTL_BINARY=/path/to/trihelmctl         use a prebuilt CLI binary instead of building
#   TRIHELM_SKIP_BUILD=1                         require prebuilt binaries (or existing release builds)
#   TRIHELM_WEB_BUNDLE=/path/to/web              prebuilt web bundle (default: dist/web if present)
#
# Installs trihelm-helper.service + trihelm-helper.socket (/run/trihelm/helper.sock,
# 0660 root:admin) for system-scope service actions after step-up.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Запустите через sudo: sudo $0" >&2
  exit 1
fi
if ! id admin >/dev/null 2>&1; then
  echo "Пользователь admin не найден: создайте его перед установкой Trihelm." >&2
  exit 1
fi
if ! getent group admin >/dev/null 2>&1; then
  echo "Группа admin не найдена: создайте её перед установкой Trihelm." >&2
  exit 1
fi
if [ ! -x /usr/sbin/nft ] && ! command -v nft >/dev/null 2>&1; then
  echo "Не найден nft: установите пакет nftables (sudo apt-get update && sudo apt-get install -y nftables)." >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
BIN_SRC="${TRIHELM_BINARY:-${PANEL_BINARY:-}}"
HELPER_BIN_SRC="${TRIHELM_HELPER_BINARY:-${PANEL_HELPER_BINARY:-}}"
CTL_BIN_SRC="${TRIHELM_CTL_BINARY:-${PANEL_CTL_BINARY:-}}"
SKIP_BUILD="${TRIHELM_SKIP_BUILD:-${PANEL_SKIP_BUILD:-0}}"
if [ -z "$BIN_SRC" ] && [ -z "$HELPER_BIN_SRC" ]; then
  # Release tarballs ship the binaries next to deploy/scripts/install.sh; use them without
  # requiring a Rust toolchain.
  if [ "$SKIP_BUILD" != "1" ] && [ -x "$REPO_DIR/trihelm-agent" ] && [ -x "$REPO_DIR/trihelm-helper" ]; then
    BIN_SRC="$REPO_DIR/trihelm-agent"
    HELPER_BIN_SRC="$REPO_DIR/trihelm-helper"
    if [ -z "$CTL_BIN_SRC" ] && [ -x "$REPO_DIR/trihelmctl" ]; then
      CTL_BIN_SRC="$REPO_DIR/trihelmctl"
    fi
    SKIP_BUILD=1
  fi
fi
if [ -z "$BIN_SRC" ] && [ -z "$HELPER_BIN_SRC" ]; then
  if [ "$SKIP_BUILD" != "1" ]; then
    echo "==> Сборка trihelm-agent и trihelm-helper (release)…"
    # Build as the invoking user (not root) so target/ stays owned by admin and
    # cargo is found in that user's ~/.cargo/bin.
    BUILD_USER="${SUDO_USER:-$(id -un)}"
    BUILD_HOME="$(getent passwd "$BUILD_USER" | cut -d: -f6 || true)"
    [ -n "$BUILD_HOME" ] || BUILD_HOME="$HOME"
    if [ "$(id -u)" -eq 0 ] && [ "$BUILD_USER" != "root" ]; then
      sudo -u "$BUILD_USER" env HOME="$BUILD_HOME" \
        PATH="$BUILD_HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin" \
        cargo build --release --locked -p trihelm-agent -p trihelm-helper -p trihelmctl --manifest-path "$REPO_DIR/Cargo.toml"
    else
      (cd "$REPO_DIR" && cargo build --release --locked -p trihelm-agent -p trihelm-helper -p trihelmctl)
    fi
  fi
fi
BIN_SRC="${BIN_SRC:-$REPO_DIR/target/release/trihelm-agent}"
HELPER_BIN_SRC="${HELPER_BIN_SRC:-$REPO_DIR/target/release/trihelm-helper}"
CTL_BIN_SRC="${CTL_BIN_SRC:-$REPO_DIR/target/release/trihelmctl}"
if [ ! -f "$BIN_SRC" ] || [ ! -x "$BIN_SRC" ]; then
  echo "Бинарь trihelm-agent не найден или не исполняемый: $BIN_SRC" >&2
  exit 1
fi
if [ ! -f "$HELPER_BIN_SRC" ] || [ ! -x "$HELPER_BIN_SRC" ]; then
  echo "Бинарь trihelm-helper не найден или не исполняемый: $HELPER_BIN_SRC" >&2
  exit 1
fi
if [ ! -f "$CTL_BIN_SRC" ] || [ ! -x "$CTL_BIN_SRC" ]; then
  echo "Бинарь trihelmctl не найден или не исполняемый: $CTL_BIN_SRC" >&2
  exit 1
fi

BIN_DIR="/opt/trihelm/bin"
BIN_DEST="$BIN_DIR/trihelm-agent"
BIN_BACKUP="$BIN_DIR/trihelm-agent.bak"
TMP_BIN="$BIN_DIR/.trihelm-agent.new.$$"
HELPER_BIN_DEST="$BIN_DIR/trihelm-helper"
HELPER_BIN_BACKUP="$BIN_DIR/trihelm-helper.bak"
HELPER_TMP_BIN="$BIN_DIR/.trihelm-helper.new.$$"
CTL_DEST="$BIN_DIR/trihelmctl"
CTL_BACKUP="$BIN_DIR/trihelmctl.bak"
CTL_TMP_BIN="$BIN_DIR/.trihelmctl.new.$$"
WEB_DIR="/opt/trihelm/web"
TMP_WEB="/opt/trihelm/.web.new.$$"
cleanup() {
  rm -f "$TMP_BIN" "$HELPER_TMP_BIN" "$CTL_TMP_BIN" \
    "$BIN_DIR/.trihelm-agent.rollback.$$" "$BIN_DIR/.trihelm-helper.rollback.$$" \
    "$BIN_DIR/.trihelmctl.rollback.$$" 2>/dev/null || true
  rm -rf "$TMP_WEB" 2>/dev/null || true
}
trap cleanup EXIT

LEGACY_CONFIG="/etc/panel/panel.toml"
CONFIG="/etc/trihelm/trihelm.toml"

migrate_from_panel() {
  local legacy_found=0
  if [ -f "$LEGACY_CONFIG" ] || [ -d /var/lib/panel ] || [ -d /opt/panel/bin ] \
    || [ -f /etc/systemd/system/panel-agent.service ]; then
    legacy_found=1
  fi
  [ "$legacy_found" = 1 ] || return 0
  echo "==> Миграция с Panel на Trihelm"

  # Stop legacy units before moving state/config to the new paths.
  systemctl disable --now panel-helper.service panel-helper.socket panel-agent.service >/dev/null 2>&1 || true

  install -d -m 0755 /etc/trihelm
  if [ -f "$LEGACY_CONFIG" ] && [ ! -f "$CONFIG" ]; then
    local tmp="$CONFIG.migrate.$$" tmp2="$CONFIG.migrate2.$$"
    sed -e 's#/var/lib/panel#/var/lib/trihelm#g' \
      -e 's#/var/log/panel#/var/log/trihelm#g' \
      -e 's#/run/panel/helper.sock#/run/trihelm/helper.sock#g' \
      -e 's#/opt/panel/web#/opt/trihelm/web#g' \
      "$LEGACY_CONFIG" > "$tmp"
    if ! grep -Eq '^[[:space:]]*web_dir[[:space:]]*=' "$tmp"; then
      awk 'BEGIN{done=0}
        /^[[:space:]]*\[/ && !done { print "web_dir = \"/opt/trihelm/web\""; done=1 }
        { print }
        END { if (!done) { print ""; print "web_dir = \"/opt/trihelm/web\"" } }' \
        "$tmp" > "$tmp2" && mv -f "$tmp2" "$tmp"
    fi
    chown root:admin "$tmp"
    chmod 0640 "$tmp"
    mv -f "$tmp" "$CONFIG"
    echo "    конфиг перенесён: $LEGACY_CONFIG -> $CONFIG"
  fi

  if [ -d /var/lib/panel ] && [ ! -e /var/lib/trihelm ]; then
    mv /var/lib/panel /var/lib/trihelm
    echo "    состояние перенесено: /var/lib/panel -> /var/lib/trihelm"
  elif [ -d /var/lib/panel ]; then
    echo "    предупреждение: /var/lib/panel оставлен рядом с /var/lib/trihelm; проверьте данные вручную" >&2
  fi
  if [ -f /var/lib/trihelm/panel.db ] && [ ! -f /var/lib/trihelm/trihelm.db ]; then
    mv /var/lib/trihelm/panel.db /var/lib/trihelm/trihelm.db
  fi
  if [ -d /var/log/panel ] && [ ! -e /var/log/trihelm ]; then
    mv /var/log/panel /var/log/trihelm
  elif [ -d /var/log/panel ]; then
    echo "    предупреждение: /var/log/panel оставлен рядом с /var/log/trihelm" >&2
  fi
  if [ -d /opt/panel/web ] && [ ! -e "$WEB_DIR" ]; then
    install -d -m 0755 /opt/trihelm
    mv /opt/panel/web "$WEB_DIR"
  fi

  rm -f /etc/systemd/system/panel-agent.service \
    /etc/systemd/system/panel-helper.service /etc/systemd/system/panel-helper.socket
  systemctl daemon-reload >/dev/null 2>&1 || true
}
migrate_from_panel

echo "==> Установка файлов"
install -d -m 0755 "$BIN_DIR"
install -m 0755 "$BIN_SRC" "$TMP_BIN"
install -m 0755 "$HELPER_BIN_SRC" "$HELPER_TMP_BIN"
install -m 0755 "$CTL_BIN_SRC" "$CTL_TMP_BIN"
if [ -f "$BIN_DEST" ]; then
  cp -p "$BIN_DEST" "$BIN_BACKUP"
fi
if [ -f "$HELPER_BIN_DEST" ]; then
  cp -p "$HELPER_BIN_DEST" "$HELPER_BIN_BACKUP"
fi
if [ -f "$CTL_DEST" ]; then
  cp -p "$CTL_DEST" "$CTL_BACKUP"
fi
mv -f "$TMP_BIN" "$BIN_DEST"
mv -f "$HELPER_TMP_BIN" "$HELPER_BIN_DEST"
mv -f "$CTL_TMP_BIN" "$CTL_DEST"
chmod 0755 "$BIN_DEST"
chmod 0755 "$HELPER_BIN_DEST"
chmod 0755 "$CTL_DEST"
cleanup
ln -sfn "$BIN_DEST" /usr/local/bin/trihelm-agent
ln -sfn "$BIN_DEST" /usr/local/bin/trihelm
ln -sfn "$HELPER_BIN_DEST" /usr/local/bin/trihelm-helper
ln -sfn "$CTL_DEST" /usr/local/bin/trihelmctl
# Compatibility aliases for .github/scripts/units that still call the old command names.
ln -sfn "$BIN_DEST" /usr/local/bin/panel-agent
ln -sfn "$BIN_DEST" /usr/local/bin/panel
ln -sfn "$HELPER_BIN_DEST" /usr/local/bin/panel-helper

if [ -n "${TRIHELM_WEB_BUNDLE:-${PANEL_WEB_BUNDLE:-}}" ]; then
  WEB_SRC="${TRIHELM_WEB_BUNDLE:-${PANEL_WEB_BUNDLE:-}}"
elif [ -d "$REPO_DIR/dist/web" ]; then
  WEB_SRC="$REPO_DIR/dist/web"
else
  WEB_SRC="$REPO_DIR/web"
fi
if [ -f "$WEB_SRC/index.html" ]; then
  echo "==> Установка веб-клиента"
  install -d -m 0755 /opt/trihelm
  rm -rf "$TMP_WEB"
  install -d -m 0755 "$TMP_WEB"
  cp -a "$WEB_SRC/." "$TMP_WEB/"
  chmod -R u=rwX,go=rX "$TMP_WEB"
  rm -rf "$WEB_DIR"
  mv "$TMP_WEB" "$WEB_DIR"
else
  echo "    веб-клиент не найден в $WEB_SRC (соберите ./.github/scripts/web-build.sh или задайте TRIHELM_WEB_BUNDLE)"
fi
if [ -d "$WEB_DIR" ] && [ -f /etc/trihelm/trihelm.toml ] \
  && ! grep -Eq '^[[:space:]]*web_dir[[:space:]]*=' /etc/trihelm/trihelm.toml; then
  echo "    подсказка: добавьте web_dir = \"$WEB_DIR\" в /etc/trihelm/trihelm.toml (или TRIHELM_WEB_DIR=$WEB_DIR), чтобы включить веб-клиент"
fi

install -d -m 0755 /etc/trihelm
if [ ! -f /etc/trihelm/trihelm.toml ]; then
  install -m 0640 -o root -g admin "$REPO_DIR/deploy/trihelm.toml" /etc/trihelm/trihelm.toml
  echo "    создан /etc/trihelm/trihelm.toml"
else
  echo "    сохранён существующий /etc/trihelm/trihelm.toml"
fi
chown root:admin /etc/trihelm/trihelm.toml
chmod 0640 /etc/trihelm/trihelm.toml

# State and logs live in /var/lib/trihelm and /var/log/trihelm (never in /home/admin).
install -d -m 0700 -o admin -g admin /var/lib/trihelm /var/log/trihelm
install -d -m 0750 -o admin -g admin /var/lib/trihelm/updates

install -m 0644 "$REPO_DIR/deploy/systemd/trihelm-agent.service" /etc/systemd/system/trihelm-agent.service
install -m 0644 "$REPO_DIR/deploy/systemd/trihelm-helper.service" /etc/systemd/system/trihelm-helper.service
install -m 0644 "$REPO_DIR/deploy/systemd/trihelm-helper.socket" /etc/systemd/system/trihelm-helper.socket

echo "==> systemd"
# The terminal and the Services module use `systemctl --user`, which needs the
# user manager (and /run/user/<uid>/bus) even when nobody is logged in.
if command -v loginctl >/dev/null 2>&1; then
  if ! loginctl enable-linger admin; then
    echo "    предупреждение: не удалось включить linger для admin (systemctl --user может быть недоступен)" >&2
  fi
fi

health_check() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 3 http://127.0.0.1:8788/health >/dev/null 2>&1
  elif command -v timeout >/dev/null 2>&1; then
    timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8788' >/dev/null 2>&1
  else
    bash -c 'exec 3<>/dev/tcp/127.0.0.1/8788' >/dev/null 2>&1
  fi
}

wait_active_healthy() {
  local _i
  for _i in $(seq 1 20); do
    if systemctl is-active --quiet trihelm-agent.service && health_check; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

rollback() {
  echo "Ошибка запуска trihelm-agent: $1" >&2
  if [ -f "$BIN_BACKUP" ]; then
    echo "Восстанавливаю предыдущий бинарь из $BIN_BACKUP" >&2
    local tmp="$BIN_DIR/.trihelm-agent.rollback.$$"
    install -m 0755 "$BIN_BACKUP" "$tmp"
    mv -f "$tmp" "$BIN_DEST"
    systemctl restart trihelm-agent.service >/dev/null 2>&1 || true
  else
    systemctl stop trihelm-agent.service >/dev/null 2>&1 || true
  fi
  if [ -f "$HELPER_BIN_BACKUP" ]; then
    echo "Восстанавливаю предыдущий trihelm-helper из $HELPER_BIN_BACKUP" >&2
    local tmp_helper="$BIN_DIR/.trihelm-helper.rollback.$$"
    install -m 0755 "$HELPER_BIN_BACKUP" "$tmp_helper"
    mv -f "$tmp_helper" "$HELPER_BIN_DEST"
    systemctl try-restart trihelm-helper.service >/dev/null 2>&1 || true
  fi
  if [ -f "$CTL_BACKUP" ]; then
    echo "Восстанавливаю предыдущий trihelmctl из $CTL_BACKUP" >&2
    local tmp_ctl="$BIN_DIR/.trihelmctl.rollback.$$"
    install -m 0755 "$CTL_BACKUP" "$tmp_ctl"
    mv -f "$tmp_ctl" "$CTL_DEST"
  fi
  exit 1
}

if ! systemctl daemon-reload \
  || ! systemctl enable --now trihelm-helper.socket \
  || ! systemctl is-active --quiet trihelm-helper.socket \
  || [ ! -S /run/trihelm/helper.sock ] \
  || ! systemctl enable trihelm-agent.service \
  || ! systemctl restart trihelm-agent.service; then
  rollback "systemctl enable/restart завершился с ошибкой"
fi
if systemctl is-active --quiet trihelm-helper.service; then
  if ! systemctl restart trihelm-helper.service; then
    rollback "не удалось перезапустить trihelm-helper.service с новым бинарём"
  fi
fi
if ! wait_active_healthy; then
  rollback "служба не активна или /health на 127.0.0.1:8788 не отвечает"
fi

sleep 1
systemctl --no-pager --lines=5 status trihelm-agent.service || true
echo
echo "Проверка: systemctl is-active trihelm-agent trihelm-helper.socket; curl -fsS http://127.0.0.1:8788/health"
echo "Дальше:"
echo "  1) Если панель ещё не инициализирована: trihelm-agent init"
echo "  2) Отпечаток TLS для клиента:           trihelm-agent fingerprint"
echo "  3) Код сопряжения для нового устройства: trihelm-agent pair"
