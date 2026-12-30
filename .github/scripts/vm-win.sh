#!/usr/bin/env bash
# Helpers for the Windows 11 lab VM. Uses the lab SSH key on port 2233.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VM_DIR="${TRIHELM_VM_DIR:-/var/lib/trihelm-lab}"
KEY="$VM_DIR/ssh/id_ed25519"
KNOWN_HOSTS="$VM_DIR/ssh/known_hosts"
PORT="${TRIHELM_WIN_SSH_PORT:-2233}"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KNOWN_HOSTS" -o IdentitiesOnly=yes -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=10)

usage() {
  cat >&2 <<'EOF'
usage: .github/scripts/vm-win.sh <command>
  ssh <remote command...>        run a command over SSH
  put <local> <remote-path>      copy a file into the VM
  get <remote-path> <local>      copy a file out of the VM
  ps <local-script.ps1>          run a PowerShell script over SSH as admin (non-interactive)
  gui <local-script.ps1>         run a PowerShell script in the interactive desktop session
                                 (validated non-elevated TrihelmGui helper)
  shot <local.png> [script]      optional script + screenshot of the Trihelm client window
  screen <local.png>             full desktop screenshot (needs GUI helper running)
  status                         container, port and SSH status
EOF
  exit 2
}

ssh_win() { ssh "${SSH_OPTS[@]}" "admin@127.0.0.1" "$@"; }

case "${1:-}" in
  ssh)
    shift
    ssh_win "$@"
    ;;
  put)
    [ $# -eq 3 ] || usage
    scp "${SSH_OPTS[@]/#-p/-P}" -q "$2" "admin@127.0.0.1:$3"
    ;;
  get)
    [ $# -eq 3 ] || usage
    scp "${SSH_OPTS[@]/#-p/-P}" -q "admin@127.0.0.1:$2" "$3"
    ;;
  ps)
    [ $# -eq 2 ] || usage
    enc="$(python3 -c 'import base64,sys; t=open(sys.argv[1],encoding="utf-8").read().replace("\r\n","\n"); print(base64.b64encode(t.encode("utf-16-le")).decode())' "$2")"
    ssh_win "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc"
    ;;
  gui)
    [ $# -eq 2 ] || usage
    local_script="$2"
    job="$(date +%s%N)-$RANDOM"
    b64="$(base64 -w0 "$local_script")"
    ssh_win "powershell -NoProfile -Command \"New-Item -ItemType Directory -Force -Path C:\\TrihelmLab | Out-Null; [IO.File]::WriteAllBytes('C:\\TrihelmLab\\cmd-$job.ps1',[Convert]::FromBase64String('$b64')); Set-Content -Path 'C:\\TrihelmLab\\run-$job.flag' -Value 'cmd-$job.ps1' -Encoding ASCII -NoNewline\""
    ssh_win "powershell -NoProfile -Command \"\$d=(Get-Date).AddSeconds(180); while (-not (Test-Path 'C:\\TrihelmLab\\done-$job.flag')) { if ((Get-Date) -gt \$d) { Write-Output TIMEOUT; exit 1 }; Start-Sleep -Milliseconds 120 }; Get-Content 'C:\\TrihelmLab\\out-$job.txt' -Raw; Remove-Item 'C:\\TrihelmLab\\cmd-$job.ps1','C:\\TrihelmLab\\run-$job.flag','C:\\TrihelmLab\\out-$job.txt','C:\\TrihelmLab\\done-$job.flag' -Force -ErrorAction SilentlyContinue; exit 0\""
    ;;
  shot)
    [ $# -ge 2 ] || usage
    local_png="$2"
    if [ $# -ge 3 ]; then
      tmp="$(mktemp /tmp/vm-win-cmd.XXXXXX.ps1)"
      cat "$3" > "$tmp"
      printf '\nShot-Client -Path "C:\\TrihelmLab\\screen.png" | Out-Null\n' >> "$tmp"
      "$0" gui "$tmp" || { rm -f "$tmp"; exit 1; }
      rm -f "$tmp"
    else
      tmp="$(mktemp /tmp/vm-win-cmd.XXXXXX.ps1)"
      printf 'Shot-Client -Path "C:\\TrihelmLab\\screen.png" | Out-Null\n' > "$tmp"
      "$0" gui "$tmp"
      rm -f "$tmp"
    fi
    "$0" get 'C:/TrihelmLab/screen.png' "$local_png"
    echo "saved $local_png"
    ;;
  screen)
    [ $# -eq 2 ] || usage
    tmp="$(mktemp /tmp/vm-win-cmd.XXXXXX.ps1)"
    printf 'Shot-Screen -Path "C:\\TrihelmLab\\screen-full.png" | Out-Null\n' > "$tmp"
    "$0" gui "$tmp"
    rm -f "$tmp"
    "$0" get 'C:/TrihelmLab/screen-full.png' "$2"
    echo "saved $2"
    ;;
  status)
    docker ps -a --filter name=trihelm-vm-windows --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    if timeout 3 bash -c "cat < /dev/null > /dev/tcp/127.0.0.1/$PORT" 2>/dev/null; then
      echo "ssh port $PORT: open"
    else
      echo "ssh port $PORT: closed"
    fi
    ;;
  *)
    usage
    ;;
esac
