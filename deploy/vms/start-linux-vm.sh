#!/usr/bin/env bash
# Boots the Debian 13 lab VM under QEMU/KVM inside the runner container.
set -euo pipefail
umask 077

VM_DIR=/vm
BASE="$VM_DIR/base.qcow2"
DISK="$VM_DIR/disk.qcow2"
SEED="$VM_DIR/seed.iso"

if [ ! -f "$BASE" ]; then
  echo "missing $BASE (Debian 13 genericcloud image)" >&2
  exit 1
fi
if [ ! -f "$DISK" ]; then
  echo "creating 24G disk overlay from base image"
  cp --reflink=auto "$BASE" "$DISK"
  qemu-img resize "$DISK" 24G
fi
if [ ! -f "$SEED" ]; then
  if [ ! -f "$VM_DIR/user-data" ] || [ ! -f "$VM_DIR/meta-data" ]; then
    echo "missing cloud-init user-data/meta-data" >&2
    exit 1
  fi
  genisoimage -quiet -output "$SEED" -volid cidata -joliet -rock \
    "$VM_DIR/user-data" "$VM_DIR/meta-data"
fi

exec qemu-system-x86_64 \
  -enable-kvm -cpu host -smp 4 -m 4096 \
  -machine q35 \
  -drive "file=$DISK,if=virtio,format=qcow2" \
  -cdrom "$SEED" \
  -netdev "user,id=net0,hostfwd=tcp:0.0.0.0:19444-:9443,hostfwd=tcp:0.0.0.0:22022-:22" \
  -device virtio-net-pci,netdev=net0 \
  -display none -serial stdio -monitor none
