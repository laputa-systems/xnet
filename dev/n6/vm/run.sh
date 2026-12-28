#!/bin/sh
# N6-F-UNIT-003 host-side VM driver skeleton for the installed Laputa VM.
#
# Boots an installed Laputa disk (left by laputa's `make installer-qemu-test`)
# on a fresh qcow2 overlay, injects the xnet proof disk through laputa's CI
# proof hook (LAPUTA_PROOF_DISK / LAPUTA_PROOF_PROGRAM on the kernel command
# line), waits on the serial console, drives suspend/resume or link-flap
# events through the QEMU monitor socket, and collects the receipt.
#
# This is a skeleton: anything depending on the final image interface is a
# TODO(image) comment. No VM was booted for this skeleton; see README.md.
#
# Safety: never edits host routes, host interfaces, /etc/resolv.conf or host
# DNS, and never runs QEMU on a host tap/bridge. The default network is QEMU
# user-mode networking with hostfwd on 127.0.0.1 only; tap mode is refused
# unless the caller states an isolated netns and sets the netns name.
#
# Usage:
#   sh dev/n6/vm/run.sh plan     # validate inputs, print receipt header + QEMU argv
#   sh dev/n6/vm/run.sh run      # boot the VM, wait for the guest drill, write receipt
#   sh dev/n6/vm/run.sh monitor stop|cont|quit   # debug helper for a running VM
#
# Exit status: 0 ok; 1 check/run failure; 2 usage; 3 missing input (image,
# kernel, firmware, proof disk, extra disk) or unsupported host capability.
#
# Required inputs (fail closed, exit 3):
#   XNET_VM_DISK          installed raw/qcow2 disk (laputa-target.img)
#   aarch64 direct boot:  XNET_VM_KERNEL (installed vmlinuz) and
#                         XNET_VM_PROOF_DISK (or XNET_VM_PROOF_DIR to build one)
#   x86_64 firmware boot: XNET_VM_FIRMWARE_CODE / XNET_VM_FIRMWARE_VARS or
#                         XNET_VM_FIRMWARE_DIR containing edk2-x86_64-code.fd and
#                         the OVMF vars template
#
# Other knobs (defaults in parentheses):
#   XNET_VM_PROFILE (qemu-maintained)   XNET_VM_ARCH (uname -m)
#   XNET_VM_QEMU (qemu-system-$arch)    XNET_VM_ACCEL (kvm on Linux, hvf on Darwin arm64)
#   XNET_VM_MACHINE (q35,accel=kvm / virt,accel=hvf,highmem=on)
#   XNET_VM_CPU (host)                  XNET_VM_MEMORY (1536M)   XNET_VM_SMP (2)
#   XNET_VM_PROOF_DISK (raw or qcow2 ext4 proof disk; attached as /dev/vdb)
#   XNET_VM_PROOF_DIR (staging dir; builds $XNET_VM_WORK/proof.img when no disk)
#   XNET_VM_WORDS (LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=xnet-drill.xsh
#                  LAPUTA_GENERATION_ID=current LAPUTA_BOOT_SERIAL=1)
#   XNET_VM_NET_MODE (user)             XNET_VM_SSH_PORT (2222)
#   XNET_VM_P2G_UDP_PORT (empty: no udp hostfwd)
#   XNET_VM_NETNS_ISOLATED (unset)      XNET_VM_NETNS (empty)   XNET_VM_TAP (empty)
#   XNET_VM_CAPTURE ($XNET_VM_WORK/underlay.pcap; empty disables filter-dump)
#   XNET_VM_WORK ($repo/.work/tmp/n6-vm; disposable)
#   XNET_VM_TIMEOUT (1800)              XNET_VM_QUIT (1: monitor quit at end)
#   XNET_VM_RECEIPT (empty: print to stdout; set to dev/n6/vm/receipts/... for a run)
#   XNET_VM_XNET_COMMIT, XNET_VM_LAPUTA_COMMIT (recorded in the receipt header)
#   XNET_VM_GUEST_ARCH (defaults to XNET_VM_ARCH), XNET_VM_XSH_SHA256,
#   XNET_VM_KEYTOOL_SHA256, XNET_VM_ADAPTER_SHA256 (receipt facts; optional)
#   XNET_VM_LAB_RESTART_SH (optional lab hook for relay/controller restart checks)
set -eu
umask 077

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)

usage() {
  sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//'
}

fail() {
  printf 'run.sh: %s\n' "$*" >&2
  exit 1
}

usage_error() {
  printf 'run.sh: %s\n' "$*" >&2
  exit 2
}

# Missing input or unsupported host capability: fail closed with exit 3.
missing() {
  printf 'run.sh: %s\n' "$*" >&2
  exit 3
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

require_file() {
  path=$1
  label=$2
  hint=${3:-}
  if [ ! -f "$path" ]; then
    printf 'run.sh: missing %s: %s\n' "$label" "$path" >&2
    [ -z "$hint" ] || printf 'run.sh: %s\n' "$hint" >&2
    exit 3
  fi
}

q() {
  # Single-quote a word for a printed shell command line.
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

detect_arch() {
  machine=$(uname -m)
  case "$machine" in
    arm64 | aarch64) printf 'aarch64' ;;
    x86_64 | amd64) printf 'x86_64' ;;
    *) printf '%s' "$machine" ;;
  esac
}

detect_accel() {
  case "$(uname -s)-$arch" in
    Darwin-aarch64) printf 'hvf' ;;
    Linux-x86_64 | Linux-aarch64) printf 'kvm' ;;
    *) printf 'tcg' ;;
  esac
}

# TODO(image): confirm the installed-image interface when the first image is
# built. The defaults below mirror laputa's system/qemu.xsh and
# system/installed_boot.xsh for qemu-maintained (Virtio2d) and qemu-workstation
# (Virgl); adjust only from evidence recorded in a probe receipt.
init_params() {
  arch=${XNET_VM_ARCH:-$(detect_arch)}
  case "$arch" in
    aarch64 | x86_64) ;;
    *) missing "unsupported XNET_VM_ARCH=$arch (aarch64 or x86_64 only)" ;;
  esac
  qemu=${XNET_VM_QEMU:-qemu-system-$arch}
  accel=${XNET_VM_ACCEL:-$(detect_accel)}
  profile=${XNET_VM_PROFILE:-qemu-maintained}
  case "$profile" in
    qemu-maintained | qemu-workstation | qemu-developer) ;;
    boxes)
      # TODO(fallback): the boxes image has no laputa CI proof hook; it needs
      # its own injection path (serial console expect and/or offline root
      # channel). Refuse until that exists; see README.md fallback section.
      missing "XNET_VM_PROFILE=boxes fallback has no proof-hook injection implemented in this skeleton (see README.md)"
      ;;
    *) usage_error "unknown XNET_VM_PROFILE=$profile" ;;
  esac
  if [ -z "${XNET_VM_MACHINE:-}" ]; then
    case "$arch-$accel" in
      x86_64-kvm) machine='q35,accel=kvm' ;;
      aarch64-hvf) machine='virt,accel=hvf,highmem=on' ;;
      aarch64-kvm) machine='virt,accel=kvm' ;;
      *) missing "no default machine for arch=$arch accel=$accel; set XNET_VM_MACHINE" ;;
    esac
  else
    machine=$XNET_VM_MACHINE
  fi
  cpu=${XNET_VM_CPU:-host}
  memory=${XNET_VM_MEMORY:-1536M}
  smp=${XNET_VM_SMP:-2}
  case "$arch" in
    x86_64) block_device=${XNET_VM_DEVICE:-virtio-blk-pci}; console=${XNET_VM_CONSOLE:-ttyS0} ;;
    aarch64) block_device=${XNET_VM_DEVICE:-virtio-blk-device}; console=${XNET_VM_CONSOLE:-ttyAMA0} ;;
  esac

  disk=${XNET_VM_DISK:-}
  [ -n "$disk" ] || missing "XNET_VM_DISK is not set (installed Laputa disk; run laputa make installer-qemu-test INSTALLER_PROFILE=$profile first)"
  require_file "$disk" "installed disk" "Set XNET_VM_DISK to target/laputa-installer-<arch>-qemu/laputa-target.img from laputa's installer-qemu-test."
  disk_format=${XNET_VM_DISK_FORMAT:-raw}
  case "$disk_format" in
    raw | qcow2) ;;
    *) usage_error "XNET_VM_DISK_FORMAT must be raw or qcow2" ;;
  esac

  work=${XNET_VM_WORK:-$repo/.work/tmp/n6-vm}
  serial_log=${XNET_VM_SERIAL_LOG:-$work/console.log}
  qemu_log=${XNET_VM_QEMU_LOG:-$work/qemu.log}
  monitor_socket=${XNET_VM_MONITOR:-$work/monitor.sock}
  overlap=$work/root-overlay.qcow2
  capture=${XNET_VM_CAPTURE:-$work/underlay.pcap}
  timeout_seconds=${XNET_VM_TIMEOUT:-1800}
  case "$timeout_seconds" in
    '' | *[!0-9]*) usage_error "XNET_VM_TIMEOUT must be an integer number of seconds" ;;
  esac
  [ "$timeout_seconds" -ge 30 ] || usage_error "XNET_VM_TIMEOUT must be at least 30 seconds"

  kernel=${XNET_VM_KERNEL:-}
  firmware_code=${XNET_VM_FIRMWARE_CODE:-}
  firmware_vars=${XNET_VM_FIRMWARE_VARS:-}
  if [ -z "$firmware_code" ] && [ -n "${XNET_VM_FIRMWARE_DIR:-}" ]; then
    firmware_code=$XNET_VM_FIRMWARE_DIR/edk2-x86_64-code.fd
    firmware_vars=$XNET_VM_FIRMWARE_DIR/edk2-i386-vars.fd
  fi

  net_mode=${XNET_VM_NET_MODE:-user}
  case "$net_mode" in
    user | tap) ;;
    *) usage_error "XNET_VM_NET_MODE must be user or tap" ;;
  esac
  ssh_port=${XNET_VM_SSH_PORT:-2222}
  p2g_udp_port=${XNET_VM_P2G_UDP_PORT:-}
  netns=${XNET_VM_NETNS:-}
  tap=${XNET_VM_TAP:-}
  netns_isolated=${XNET_VM_NETNS_ISOLATED:-0}

  proof_disk=${XNET_VM_PROOF_DISK:-}
  proof_dir=${XNET_VM_PROOF_DIR:-}
  words=${XNET_VM_WORDS:-LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=xnet-drill.xsh LAPUTA_GENERATION_ID=current LAPUTA_BOOT_SERIAL=1}
  quit_at_end=${XNET_VM_QUIT:-1}
  receipt_out=${XNET_VM_RECEIPT:-}
  xnet_commit=${XNET_VM_XNET_COMMIT:-$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)}
  laputa_commit=${XNET_VM_LAPUTA_COMMIT:-unknown}
  xsh_sha256=${XNET_VM_XSH_SHA256:-unknown}
  keytool_sha256=${XNET_VM_KEYTOOL_SHA256:-unknown}
  adapter_sha256=${XNET_VM_ADAPTER_SHA256:-unknown}
  guest_arch=${XNET_VM_GUEST_ARCH:-$arch}
}

# Resolve the proof disk: use XNET_VM_PROOF_DISK, or build one from
# XNET_VM_PROOF_DIR (TODO(image): the staging layout is documented in
# README.md "Copy-in"; the final image contract may change it).
resolve_proof_disk() {
  if [ -n "$proof_disk" ]; then
    require_file "$proof_disk" "proof disk" "Build the proof disk from dev/n6/vm staging (README.md Copy-in) or unset XNET_VM_PROOF_DISK."
    return 0
  fi
  if [ -z "$proof_dir" ]; then
    return 0
  fi
  [ -d "$proof_dir" ] || missing "XNET_VM_PROOF_DIR is not a directory: $proof_dir"
  [ -f "$proof_dir/setup.xsh" ] || missing "proof staging lacks setup.xsh: $proof_dir/setup.xsh"
  mkdir -p "$work"
  img=$work/proof.img
  if [ ! -f "$img" ]; then
    if command -v mkfs.ext4 >/dev/null 2>&1; then
      mkfs.ext4 -q -F -d "$proof_dir" "$img" 512M
    elif [ "$(uname -s)" = Darwin ] && command -v docker >/dev/null 2>&1; then
      # macOS has no host mkfs.ext4: use the pinned Alpine container offline.
      # TODO(image): pin the container digest instead of alpine:3.25.
      docker run --rm --network none -v "$proof_dir:/staging:ro" -v "$work:/out" alpine:3.25 \
        sh -c 'apk add --no-cache e2fsprogs >/dev/null && mkfs.ext4 -q -F -d /staging /out/proof.img 512M' >&2
    else
      missing "no way to build an ext4 proof disk (need host mkfs.ext4, or docker on macOS); set XNET_VM_PROOF_DISK to a prebuilt ext4 image"
    fi
  fi
  proof_disk=$img
  words=$(printf '%s' "$words" | sed 's#LAPUTA_PROOF_DISK=[^ ]*#LAPUTA_PROOF_DISK=/dev/vdb#')
  case " $words " in
    *" LAPUTA_PROOF_PROGRAM="*) ;;
    *) words="$words LAPUTA_PROOF_PROGRAM=xnet-drill.xsh" ;;
  esac
}

check_host_capabilities() {
  if [ "$net_mode" = tap ]; then
    if [ "$netns_isolated" != 1 ] || [ -z "$netns" ] || [ -z "$tap" ]; then
      missing "tap networking is refused without an isolated netns: set XNET_VM_NETNS_ISOLATED=1, XNET_VM_NETNS and XNET_VM_TAP (never a host tap/bridge)"
    fi
    command -v ip >/dev/null 2>&1 || missing "ip is needed for netns exec (tap mode)"
  fi
  if [ "$arch" = x86_64 ]; then
    # Installed disk boots through OVMF firmware (laputa system/qemu.xsh).
    require_file "$firmware_code" "x86_64 firmware code (edk2-x86_64-code.fd)" "Set XNET_VM_FIRMWARE_DIR to QEMU's share/qemu or XNET_VM_FIRMWARE_CODE/XNET_VM_FIRMWARE_VARS."
    require_file "$firmware_vars" "x86_64 firmware vars template (edk2-i386-vars.fd)" "Set XNET_VM_FIRMWARE_DIR to QEMU's share/qemu."
  else
    require_file "$kernel" "aarch64 installed kernel (vmlinuz)" "Set XNET_VM_KERNEL to target/laputa/$profile/current/vmlinuz from laputa (aarch64 boots the installed disk with -kernel/-append)."
  fi
  [ -x "$(command -v "$qemu" 2>/dev/null || true)" ] || missing "QEMU binary not found or not executable: $qemu (install qemu-system-$arch or set XNET_VM_QEMU)"
  command -v qemu-img >/dev/null 2>&1 || missing "qemu-img is required to create the per-run qcow2 overlay"
}

prepare_work() {
  mkdir -p "$work"
  rm -f "$serial_log" "$qemu_log" "$monitor_socket" "$capture" "$work/qemu.argv" "$work/gpu.args" "$work/qemu.pid"
  mkdir -p "$(dirname -- "$serial_log")" "$(dirname -- "$qemu_log")" "$(dirname -- "$monitor_socket")"
  [ -z "$capture" ] || mkdir -p "$(dirname -- "$capture")"
  # Fresh per-run overlay: the installed disk stays as installed.
  rm -f "$overlap"
  qemu-img create -q -f qcow2 -b "$disk" -F "$disk_format" "$overlap"
  if [ "$arch" = x86_64 ]; then
    vars_copy=$work/vars.fd
    cp "$firmware_vars" "$vars_copy"
    chmod 600 "$vars_copy"
  fi
}

# TODO(image): these defaults mirror laputa's system/qemu.xsh argv for the
# profile; verify on the first boot and record argv in the receipt.
gpu_args() {
  case "$profile" in
    qemu-maintained)
      printf '%s\n' -device "virtio-gpu-pci,xres=1280,yres=800"
      ;;
    qemu-workstation | qemu-developer)
      printf '%s\n' -device "virtio-gpu-pci,xres=1280,yres=800"
      if [ "${XNET_VM_GUI:-0}" = 1 ]; then
        printf '%s\n' -device "virtio-gpu-gl-pci,xres=1280,yres=800"
      fi
      ;;
    boxes)
      ;;
  esac
}

# Write one argv word per line to $work/qemu.argv (newlines in values refused).
add_arg() {
  case "$1" in
    *'
'*) missing "QEMU argument contains a newline: $1" ;;
  esac
  printf '%s\n' "$1" >> "$work/qemu.argv"
}

build_argv() {
  : > "$work/qemu.argv"
  add_arg "$qemu"
  add_arg -M
  add_arg "$machine"
  if [ "$arch" = x86_64 ]; then
    add_arg -vga
    add_arg none
  fi
  add_arg -cpu
  add_arg "$cpu"
  add_arg -smp
  add_arg "$smp"
  add_arg -m
  add_arg "$memory"

  if [ "$arch" = x86_64 ]; then
    add_arg -drive
    add_arg "if=pflash,format=raw,unit=0,readonly=on,file=$firmware_code"
    add_arg -drive
    add_arg "if=pflash,format=raw,unit=1,snapshot=on,file=$vars_copy"
    add_arg -smbios
    add_arg "type=11,value=laputa.cmdline-extra=$words"
  else
    case "$accel-$arch" in
      hvf-aarch64) console_words="earlycon=pl011,mmio,0x09000000 keep_bootcon console=$console" ;;
      *) console_words="earlycon=pl011,mmio,0x09000000 keep_bootcon console=$console" ;;
    esac
    add_arg -kernel
    add_arg "$kernel"
    add_arg -append
    add_arg "$console_words ignore_loglevel devtmpfs.mount=1 root=PARTLABEL=LAPUTA_ROOT rootfstype=ext4 rootwait rootdelay=2 rw init=/init loglevel=8 XSH_LINUX_REAL=1 XSH_UNIX_REAL=1 $words"
  fi

  add_arg -drive
  add_arg "if=none,id=root,format=qcow2,file=$overlap"
  add_arg -device
  if [ "$arch" = x86_64 ]; then
    add_arg "$block_device,drive=root,bootindex=0"
  else
    add_arg "$block_device,drive=root"
  fi

  if [ -n "$proof_disk" ]; then
    add_arg -drive
    add_arg "if=none,id=proof,format=raw,readonly=on,file=$proof_disk"
    add_arg -device
    add_arg "$block_device,drive=proof"
  fi

  case "$net_mode" in
    user)
      hostfwd="tcp:127.0.0.1:$ssh_port-:22"
      if [ -n "$p2g_udp_port" ]; then
        hostfwd="$hostfwd,udp:127.0.0.1:$p2g_udp_port-:51820"
      fi
      add_arg -netdev
      add_arg "user,id=net0,hostfwd=$hostfwd"
      add_arg -device
      add_arg virtio-net-pci,netdev=net0
      ;;
    tap)
      add_arg -netdev
      add_arg "tap,id=net0,ifname=$tap,script=no,downscript=no"
      add_arg -device
      add_arg virtio-net-pci,netdev=net0
      ;;
  esac

  if [ -n "$capture" ]; then
    add_arg -object
    add_arg "filter-dump,id=cap,netdev=net0,file=$capture"
  fi

  gpu_args > "$work/gpu.args"
  while IFS= read -r arg; do add_arg "$arg"; done < "$work/gpu.args"
  if [ "${XNET_VM_GUI:-0}" = 1 ] && [ "$arch" = x86_64 ]; then
    add_arg -display
    add_arg egl-headless
  else
    add_arg -display
    add_arg none
  fi
  add_arg -serial
  add_arg "file:$serial_log"
  add_arg -monitor
  add_arg "unix:$monitor_socket,server=on,wait=off"
  add_arg -no-reboot
  add_arg -run-with
  add_arg exit-with-parent=on
  if [ "${XNET_VM_GUI:-0}" = 1 ] && [ "$arch" = x86_64 ]; then
    add_arg -device
    add_arg virtio-keyboard-pci
    add_arg -device
    add_arg virtio-tablet-pci
    add_arg -device
    add_arg virtio-mouse-pci
  fi
}

qemu_argv_string() {
  out=""
  while IFS= read -r word; do
    if [ -z "$out" ]; then out=$(q "$word"); else out="$out $(q "$word")"; fi
  done < "$work/qemu.argv"
  if [ "$net_mode" = tap ]; then
    printf 'ip netns exec %s %s' "$netns" "$out"
  else
    printf '%s' "$out"
  fi
}

write_header() {
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf 'case=N6-F-UNIT-003\n'
  printf 'title=installed Laputa Desktop VM integration through xnet\n'
  printf 'date=%s\n' "$now"
  printf 'xnet_commit=%s\n' "$xnet_commit"
  printf 'laputa_commit=%s\n' "$laputa_commit"
  printf 'laputa_profile=%s\n' "$profile"
  if [ "${XNET_VM_STAGE:-1}" = 2 ]; then printf 'stage=2\n'; else printf 'stage=1\n'; fi
  printf 'image=%s image_bytes=%s disk_sha256=%s\n' "$disk" "$(wc -c < "$disk" | tr -d ' ')" "$(sha256_file "$disk")"
  printf 'image_format=%s\n' "$disk_format"
  printf 'proof_disk=%s\n' "${proof_disk:-none}"
  printf 'xsh_sha256=%s\n' "$xsh_sha256"
  printf 'keytool_sha256=%s\n' "$keytool_sha256"
  printf 'adapter_sha256=%s\n' "$adapter_sha256"
  printf 'qemu_version=%s\n' "$("$qemu" --version 2>&1 | head -1)"
  printf 'host=%s host_uname=%s\n' "$(uname -n)" "$(uname -a)"
  printf 'accel=%s machine=%s cpu=%s memory=%s smp=%s\n' "$accel" "$machine" "$cpu" "$memory" "$smp"
  printf 'guest_arch=%s guest_profile=%s\n' "$guest_arch" "$profile"
  printf 'boot_words=%s\n' "$words"
  printf 'net_mode=%s' "$net_mode"
  if [ "$net_mode" = user ]; then printf ' hostfwd=tcp:127.0.0.1:%s-:22' "$ssh_port"; fi
  if [ "$net_mode" = tap ]; then printf ' netns=%s tap=%s isolated=%s' "$netns" "$tap" "$netns_isolated"; fi
  printf '\n'
  printf 'capture=%s\n' "${capture:-none}"
  printf 'work=%s\n' "$work"
  printf 'qemu_argv=%s\n' "$(qemu_argv_string)"
}

# Write a line to the receipt stream (stdout or $XNET_VM_RECEIPT).
receipt() {
  if [ -n "$receipt_out" ]; then
    printf '%s\n' "$1" >> "$receipt_out"
  else
    printf '%s\n' "$1"
  fi
}

# Poll the serial console log for MARKER within TIMEOUT seconds. Fails on the
# image's own failure markers.
serial_wait() {
  marker=$1
  limit=${2:-$timeout_seconds}
  elapsed=0
  while [ "$elapsed" -lt "$limit" ]; do
    if [ -f "$serial_log" ]; then
      if grep -q -F -- "$marker" "$serial_log" 2>/dev/null; then
        return 0
      fi
      for bad in "Kernel panic" "not syncing" "LAPUTA_STATE_RESCUE" "LAPUTA_WORKSTATION_FAILED" "XNET_GUEST_CHECKS_FAILED" "LAPUTA_INSTALLER_CI_FAILED"; do
        if grep -q -F -- "$bad" "$serial_log" 2>/dev/null; then
          printf 'run.sh: serial console reported failure marker: %s\n' "$bad" >&2
          return 1
        fi
      done
    fi
    if [ -f "$work/qemu.pid" ]; then
      pid=$(cat "$work/qemu.pid")
      if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        printf 'run.sh: QEMU exited before marker: %s\n' "$marker" >&2
        [ -f "$qemu_log" ] && tail -n 40 "$qemu_log" >&2 || true
        return 1
      fi
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done
  printf 'run.sh: timed out after %ss waiting for marker: %s\n' "$limit" "$marker" >&2
  [ -f "$serial_log" ] && tail -n 60 "$serial_log" >&2 || true
  return 1
}

# Send one HMP command to the QEMU monitor unix socket. Needs socat, nc -U or
# python3; fails closed with exit 3 when none is present.
monitor_cmd() {
  command_word=$1
  sock=${XNET_VM_MONITOR:-$monitor_socket}
  [ -S "$sock" ] || missing "monitor socket is not present: $sock (is the VM running?)"
  if command -v socat >/dev/null 2>&1; then
    printf '%s\n' "$command_word" | socat - "UNIX-CONNECT:$sock" >/dev/null 2>&1 || missing "monitor command '$command_word' failed on $sock"
  elif command -v nc >/dev/null 2>&1 && nc -h 2>&1 | grep -q -- '-U'; then
    printf '%s\n' "$command_word" | nc -U "$sock" >/dev/null 2>&1 || missing "monitor command '$command_word' failed on $sock"
  else
    missing "no unix-socket client for the QEMU monitor (need socat or nc -U)"
  fi
}

# TODO(image): orchestrate the disruption checks once the guest markers are
# settled. The guest prints XNET_EVENT <name> lines on the serial console; the
# host triggers each event here and records wall-clock milliseconds.
orchestrate_events() {
  # TODO(roaming): wait for "XNET_EVENT roaming-ready", run monitor_cmd
  # "set_link net0 off", sleep 2, monitor_cmd "set_link net0 on"; or, when
  # XNET_VM_LAB_RESTART_SH is set, run "$XNET_VM_LAB_RESTART_SH" relay|controller
  # for the reconnect checks.
  # TODO(suspend): wait for "XNET_EVENT suspend-ready", record t0, monitor_cmd
  # stop, sleep 5, record t1, monitor_cmd cont; the guest records the resume.
  return 0
}

run_vm() {
  if [ -n "$receipt_out" ]; then
    : > "$receipt_out"
  fi
  receipt "$(write_header)"
  if [ "$net_mode" = tap ]; then
    # TODO(image): run the QEMU argv inside the isolated netns (the lab driver
    # creates it unprivileged inside a container; see README.md topology).
    missing "tap mode is a skeleton path: run the argv inside the isolated netns $netns once the lab driver is implemented"
  fi
  set --
  while IFS= read -r word; do
    set -- "$@" "$word"
  done < "$work/qemu.argv"
  "$qemu" "$@" > "$qemu_log" 2>&1 &
  qpid=$!
  printf '%s\n' "$qpid" > "$work/qemu.pid"
  rc=0
  if ! serial_wait "XNET_EVENT boot-ready" "$timeout_seconds"; then
    rc=1
  fi
  if [ "$rc" -eq 0 ]; then
    orchestrate_events || rc=1
  fi
  if [ "$rc" -eq 0 ]; then
    if ! serial_wait "XNET_GUEST_CHECKS_DONE" "$timeout_seconds"; then
      rc=1
    fi
  fi
  if [ "$quit_at_end" = 1 ] && [ "$rc" -eq 0 ]; then
    monitor_cmd quit || true
  fi
  if [ "$rc" -eq 0 ]; then
    wait "$qpid" 2>/dev/null || true
  else
    kill "$qpid" 2>/dev/null || true
    sleep 1
    kill -9 "$qpid" 2>/dev/null || true
  fi
  collect_receipt "$rc"
  return "$rc"
}

collect_receipt() {
  rc=$1
  if [ -f "$serial_log" ]; then
    while IFS= read -r line; do
      case "$line" in
        XNET_CHECK\ * | XNET_GUEST_CHECKS_* | XNET_EVENT\ *)
          receipt "$line"
          ;;
      esac
    done < "$serial_log"
  fi
  receipt "--- raw excerpts ---"
  if [ -f "$serial_log" ]; then
    tail -n 40 "$serial_log" | while IFS= read -r line; do receipt "| $line"; done
  fi
  if [ -f "$qemu_log" ]; then
    tail -n 20 "$qemu_log" | while IFS= read -r line; do receipt "| qemu: $line"; done
  fi
  if [ -n "$capture" ] && [ -f "$capture" ]; then
    receipt "pcap_bytes=$(wc -c < "$capture" | tr -d ' ')"
    marker=${XNET_VM_MARKER:-}
    if [ -z "$marker" ] && [ -f "$serial_log" ]; then
      marker=$(sed -n 's/^XNET_MARKER //p' "$serial_log" 2>/dev/null | tail -1)
    fi
    if [ -n "$marker" ]; then
      hits=$(grep -a -F -c -- "$marker" "$capture" 2>/dev/null || true)
      hits=${hits:-0}
      if [ "$hits" -eq 0 ]; then
        receipt "XNET_CHECK zero-plaintext-host PASS pcap_marker=$marker pcap_marker_hits=0"
      else
        receipt "XNET_CHECK zero-plaintext-host FAIL pcap_marker=$marker pcap_marker_hits=$hits"
      fi
    fi
  fi
  passes=$(grep -c '^XNET_CHECK .* PASS' "$serial_log" 2>/dev/null || true)
  fails=$(grep -c '^XNET_CHECK .* FAIL' "$serial_log" 2>/dev/null || true)
  receipt "summary pass=${passes:-0} fail=${fails:-0} run_exit=$rc"
}

case "${1:-}" in
  plan | run | monitor)
    action=$1
    ;;
  -h | --help | help)
    usage
    exit 0
    ;;
  *)
    usage_error "usage: sh dev/n6/vm/run.sh plan|run|monitor <cmd>"
    ;;
esac

init_params
resolve_proof_disk
check_host_capabilities
prepare_work
build_argv

case "$action" in
  plan)
    write_header
    ;;
  run)
    run_vm
    ;;
  monitor)
    [ $# -eq 2 ] || usage_error "usage: sh dev/n6/vm/run.sh monitor stop|cont|quit"
    monitor_cmd "$2"
    ;;
esac
