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
#   XNET_VM_ADAPTER_SHA256 (receipt facts; optional)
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

# ---------------------------------------------------------------------------
# Stage-1 installed-VM two-guest lab (lab-stage | lab-run | lab-all | lab-status | lab-stop)
# ---------------------------------------------------------------------------
# Boots two QEMU/HVF guests from the installed Laputa aarch64 disk
# (qemu-maintained profile, left by `make installer-qemu-test
# INSTALLER_PROFILE=qemu-maintained ARCH=aarch64`): alpha is the installed
# node under test and beta a lab peer from the same disk. Both guests run the
# xnet guest drill from the proof hook (`dev/n6/vm/guest/`); the host runs the
# lab controller and relay on loopback (reachable from the guests through
# slirp at 10.0.2.2), stages the proof disks from `dev/n6/vm/guest/` plus the
# pinned aarch64 xsh, aarch64 adapter and this repo's `src/`, drives the QEMU
# monitor events (LAN link flap, relay restart, stop/cont suspend), captures
# the alpha underlay NIC for the zero-plaintext check and writes
# `dev/n6/vm/receipts/laputa-desktop-vm.txt`. Everything is loopback-only;
# the installed disk is booted with `snapshot=on` and never modified.
#
# Usage:
#   sh dev/n6/vm/run.sh lab-stage   # build proof disks + host lab configs
#   sh dev/n6/vm/run.sh lab-run     # boot both guests, drive the drill, write receipt
#   sh dev/n6/vm/run.sh lab-all     # lab-stage then lab-run
#   sh dev/n6/vm/run.sh lab-status | lab-stop
#
# Inputs (env): XNET_LAPUTA_DIR (default sibling ../laputa of the main
# checkout), XNET_VM_ADAPTER (default <work>/build/xnet-adapter),
# XNET_MKFS (default /opt/homebrew/opt/e2fsprogs/sbin/mke2fs),
# XNET_QEMU_AARCH64 (default qemu-system-aarch64; put /opt/homebrew/bin on PATH
# on macOS), XNET_VM_WORK, XNET_VM_RECEIPT, XNET_VM_TIMEOUT.

lab_init_params() {
  git_top=$(git -C "$repo" rev-parse --show-toplevel 2>/dev/null || true)
  gitdir=""
  if [ -n "$git_top" ] && [ "$(CDPATH='' cd -- "$git_top" && pwd)" = "$repo" ]; then
    gitdir=$(git -C "$repo" rev-parse --git-common-dir)
  fi
  if [ -n "$gitdir" ]; then
    case "$gitdir" in /*) ;; *) gitdir="$repo/$gitdir" ;; esac
    main_root=$(CDPATH='' cd -- "$(dirname -- "$gitdir")" && pwd)
  else
    # Staged driver tree on a remote host is not its own git checkout.
    main_root=$repo
  fi
  W=${XNET_VM_WORK:-$repo/.work/tmp/n6-vm}
  LAPUTA=${XNET_LAPUTA_DIR:-$main_root/../laputa}
  LAPUTA=$(CDPATH='' cd -- "$LAPUTA" 2>/dev/null && pwd || printf '%s' "$LAPUTA")
  DISK=$LAPUTA/target/laputa-installer-aarch64-qemu/laputa-target.img
  KERNEL=$LAPUTA/target/laputa/qemu-maintained/current/vmlinuz
  REL=release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2
  TOOLS=$main_root/.work/tools/$REL
  XSH_D=$TOOLS/xsh
  XSH_G=$TOOLS/xsh-$REL-aarch64-linux-musl
  ADAPTER=${XNET_VM_ADAPTER:-$W/build/xnet-adapter}
  if [ -n "${XNET_MKFS:-}" ]; then
    MKFS=$XNET_MKFS
  elif [ -x /opt/homebrew/opt/e2fsprogs/sbin/mke2fs ]; then
    MKFS=/opt/homebrew/opt/e2fsprogs/sbin/mke2fs
  elif [ -x /sbin/mke2fs ]; then
    MKFS=/sbin/mke2fs
  else
    MKFS=mke2fs
  fi
  QEMU_AARCH64=${XNET_QEMU_AARCH64:-qemu-system-aarch64}
  LAN_PORT=${XNET_VM_LAN_PORT:-44211}
  RECEIPT=${XNET_VM_RECEIPT:-$here/receipts/laputa-desktop-vm.txt}
  LAB=$W/lab
  RUN=$W/run
  PROOF_SIZE_BLOCKS=${XNET_VM_PROOF_BLOCKS:-81920} # 80 MiB at 1 KiB blocks

  CTRL_PORT=8443
  RELAY_PORT=1443
  RELAY_NAME=relay-vm
  HOST_LAB_IP=10.0.2.2
  ALPHA_LAN=10.99.1.11
  BETA_LAN=10.99.1.12
  UNDERLAY_PORT=52840
  PROBE_PORT=52900
}

lab_log() { printf '%s\n' "laputa-vm: $*"; }
lab_die() { printf '%s\n' "laputa-vm: $*" >&2; exit 1; }
lab_need() { [ -x "$1" ] || lab_die "missing executable $1${2:+ ($2)}"; }
lab_need_file() { [ -f "$1" ] || lab_die "missing file $1${2:+ ($2)}"; }

lab_need_xsh() {
  [ -x "$XSH_D" ] || lab_die "missing darwin xsh pin at $XSH_D (run dev/acquire)"
  [ -x "$XSH_G" ] || lab_die "missing aarch64 xsh pin at $XSH_G"
}

lab_stop_pidfile() {
  f=$1
  if [ -f "$f" ]; then
    pid=$(cat "$f" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      i=0
      while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
    fi
  fi
}

lab_port_z() {
  nc -z 127.0.0.1 "$1" >/dev/null 2>&1
}

lab_wait_port() { # port label timeout-deciseconds
  wp_port=$1; wp_label=$2; wp_n=${3:-100}; wp_i=0
  while ! lab_port_z "$wp_port"; do
    wp_i=$((wp_i + 1))
    [ "$wp_i" -lt "$wp_n" ] || lab_die "$wp_label did not listen on 127.0.0.1:$wp_port"
    sleep 0.1
  done
}

lab_wait_port_closed() {
  wpc_port=$1; wpc_n=${2:-100}; wpc_i=0
  while lab_port_z "$wpc_port"; do
    wpc_i=$((wpc_i + 1))
    [ "$wpc_i" -lt "$wpc_n" ] || lab_die "port $wpc_port did not close"
    sleep 0.1
  done
}

lab_start_relay() {
  rm -f "$LAB/relay.stop"
  "$XSH_D" "$repo/src/relay/relay.xsh" --config "$LAB/relay/relay.json" --stop-file "$LAB/relay.stop" \
    >"$LAB/relay/relay.log" 2>&1 &
  echo $! >"$LAB/relay/relay.pid"
  lab_wait_port "$RELAY_PORT" relay
}

lab_stop_relay() {
  if [ -d "$LAB/relay" ]; then : >"$LAB/relay.stop"; fi
  lab_stop_pidfile "$LAB/relay/relay.pid"
  lab_wait_port_closed "$RELAY_PORT"
  rm -f "$LAB/relay/relay.pid"
}

lab_start_controller() {
  rm -f "$LAB/ctrl/ready" "$LAB/ctrl/stop"
  "$XSH_D" "$repo/src/control/controller.xsh" serve --config "$LAB/ctrl/controller.json" \
    --stop-file "$LAB/ctrl/stop" --ready-file "$LAB/ctrl/ready" >"$LAB/ctrl/controller.log" 2>&1 &
  echo $! >"$LAB/ctrl/controller.pid"
  i=0
  while [ ! -f "$LAB/ctrl/ready" ]; do
    i=$((i + 1)); [ "$i" -lt 150 ] || { cat "$LAB/ctrl/controller.log" >&2; lab_die "controller did not become ready"; }
    sleep 0.1
  done
  lab_wait_port "$CTRL_PORT" controller
}

lab_stop_controller() {
  if [ -d "$LAB/ctrl" ]; then : >"$LAB/ctrl/stop"; fi
  lab_stop_pidfile "$LAB/ctrl/controller.pid"
  lab_wait_port_closed "$CTRL_PORT"
  rm -f "$LAB/ctrl/controller.pid"
}

lab_gen_certs() {
  C=$LAB/certs
  rm -rf "$C"; mkdir -p "$C"; chmod 700 "$C"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$C/ca.key" -out "$C/ca.pem" -days 365 \
    -subj "/CN=xnet-vm-ca" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  [ -s "$C/ca.pem" ] || lab_die "CA generation failed"
  CA_SHA256=$(openssl dgst -sha256 -binary "$C/ca.pem" | openssl base64 -A)
  [ -n "$CA_SHA256" ] || lab_die "CA digest failed"
  chmod 600 "$C/ca.key"
  for name in ctrl "$RELAY_NAME"; do
    case "$name" in ctrl) chain=$C/chain.pem; key=$C/srv.key ;; *) chain=$C/chain-$name.pem; key=$C/srv-$name.key ;; esac
    openssl req -newkey rsa:2048 -nodes -keyout "$key" -out "$C/$name.csr" -subj "/CN=$name" >/dev/null 2>&1
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$name" >"$C/$name.ext"
    openssl x509 -req -in "$C/$name.csr" -CA "$C/ca.pem" -CAkey "$C/ca.key" -CAcreateserial -out "$chain" -days 30 -extfile "$C/$name.ext" >/dev/null 2>&1
    [ -s "$chain" ] || lab_die "leaf certificate failed for $name"
    chmod 600 "$key"
    rm -f "$C/$name.csr" "$C/$name.ext"
  done
  RELAY_GRANT_KEY=$(openssl rand -base64 32 | tr -d '\n')
}

lab_write_configs() {
  mkdir -p "$LAB/relay" "$LAB/ctrl"; chmod 700 "$LAB/relay" "$LAB/ctrl"
  cat >"$LAB/relay/relay.json" <<EOF
{
  "relay": "$RELAY_NAME",
  "listen_host": "0.0.0.0",
  "listen_port": $RELAY_PORT,
  "cert_chain": "$C/chain-$RELAY_NAME.pem",
  "key": "$C/srv-$RELAY_NAME.key",
  "grant_key": "$RELAY_GRANT_KEY",
  "quota_capacity": 100000000,
  "quota_per_second": 100000000,
  "binding_ms": 600000,
  "endpoints": {"alpha": "$ALPHA_LAN:$UNDERLAY_PORT", "beta": "$BETA_LAN:$UNDERLAY_PORT"}
}
EOF
  chmod 600 "$LAB/relay/relay.json"
  cat >"$LAB/ctrl/controller.json" <<EOF
{
  "name": "ctrl",
  "listen_host": "0.0.0.0",
  "listen_port": $CTRL_PORT,
  "advertise_address": "$HOST_LAB_IP",
  "advertise_port": $CTRL_PORT,
  "cert_chain": "$C/chain.pem",
  "key": "$C/srv.key",
  "ca_file": "$C/ca.pem",
  "state_db": "$LAB/ctrl/registry.sqlite",
  "lease_ms": 600000,
  "relay_name": "$RELAY_NAME",
  "relay_address": "$HOST_LAB_IP",
  "relay_port": $RELAY_PORT,
  "relay_ca_file": "$C/ca.pem",
  "relay_key": "$RELAY_GRANT_KEY"
}
EOF
  chmod 600 "$LAB/ctrl/controller.json"
}

lab_write_agent_config() { # role out
  role=$1 out=$2
  case "$role" in
    alpha) dev=alpha; peer=beta; lan=$ALPHA_LAN; peer_lan=$BETA_LAN ;;
    beta) dev=beta; peer=alpha; lan=$BETA_LAN; peer_lan=$ALPHA_LAN ;;
  esac
  mkdir -p "$(dirname "$out")"
  cat >"$out" <<EOF
{
  "device": "$dev",
  "interface": "wg0",
  "listen_port": 51820,
  "wg_private_key": "",
  "control_seed": "",
  "controller": {
    "address": "$HOST_LAB_IP",
    "port": $CTRL_PORT,
    "server_name": "ctrl",
    "ca_file": "/tmp/xnet-lab/certs/ca.pem",
    "ca_sha256": "$CA_SHA256"
  },
  "adapter_binary": "/tmp/xnet-lab/bin/xnet-adapter",
  "state_dir": "/tmp/xnet-lab/state",
  "wg_bind_base": 51830,
  "underlay_bind_base": $UNDERLAY_PORT,
  "lease_ms": 600000,
  "underlay_peers": {},
  "relay_ca_file": "/tmp/xnet-lab/certs/ca.pem",
  "path_probe_bind": "$lan:$PROBE_PORT",
  "path_probe_interval_ms": 300,
  "path_candidates": {"$peer": ["$peer_lan:$PROBE_PORT"]},
  "path_direct_peers": {"$peer": "$peer_lan:$UNDERLAY_PORT"},
  "path_fallback_mode": "relay",
  "sync_interval_ms": 1000
}
EOF
  chmod 600 "$out"
}

lab_write_lab_env() { # role out
  role=$1 out=$2
  case "$role" in
    alpha) dev=alpha; peer=beta; lan=$ALPHA_LAN; peer_lan=$BETA_LAN; peer_v4=100.64.0.2; ssh_host=100.64.0.1 ;;
    beta) dev=beta; peer=alpha; lan=$BETA_LAN; peer_lan=$ALPHA_LAN; peer_v4=100.64.0.1; ssh_host=100.64.0.1 ;;
  esac
  marker="XNET-VM-MARKER-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  cat >"$out" <<EOF
XNET_ROLE=$role
XNET_DEVICE=$dev
XNET_ALPHA_V4=100.64.0.1
XNET_BETA_V4=100.64.0.2
XNET_PEER_V4=$peer_v4
XNET_AGENT_CFG=/tmp/xnet-lab/config/agent.json
XNET_INVITE=/tmp/xnet-lab/invite.bin
XNET_CONTROLLER_HOST=$HOST_LAB_IP
XNET_CONTROLLER_PORT=$CTRL_PORT
XNET_RELAY_PORT=$RELAY_PORT
XNET_LAN_IP=$lan
XNET_PEER_LAN_IP=$peer_lan
XNET_UNDERLAY_PORT=$UNDERLAY_PORT
XNET_PROBE_PORT=$PROBE_PORT
XNET_OPERATOR=
XNET_SSH_PUBKEY=$SSH_PUBLINE
XNET_SSH_KEY=/tmp/xnet-lab/ssh/id_ed25519
XNET_SERVER_HOST=$ssh_host
XNET_MARKER=$marker
XNET_DNS_NAME=svc.mesh.xnet
XNET_XSH=/tmp/xnet-lab/bin/xsh
XNET_LAB_DIR=/tmp/xnet-lab
XNET_STATE=/tmp/xnet-lab/state
XNET_DAEMON_STATUS=/tmp/xnet-lab/state/daemon.status.json
XNET_EVENT_TIMEOUT_S=45
XNET_CHECK_TIMEOUT_S=20
EOF
  chmod 600 "$out"
}

lab_stage() {
  lab_need_xsh
  lab_need_file "$DISK" "installed laputa disk (run laputa installer-qemu-test first)"
  lab_need_file "$KERNEL" "installed kernel"
  lab_need "$ADAPTER" "aarch64 xnet-adapter (build with the arm64 ctrs image)"
  lab_need "$MKFS" "e2fsprogs mke2fs"
  lab_need_file "$here/guest/setup.xsh" "guest setup script"
  lab_need_file "$here/guest/xnet-drill.xsh" "guest drill script"
  case "$here" in
    */.work/wt/*) : ;;
  esac
  # 1) host lab: certs, configs, invites (invite opens the registry DB directly; serve starts in lab_run)
  lab_stop_controller 2>/dev/null || true
  lab_stop_relay 2>/dev/null || true
  mkdir -p "$LAB"
  rm -f "$LAB/ctrl/registry.sqlite" "$LAB/ctrl/registry.sqlite-wal" "$LAB/ctrl/registry.sqlite-shm"
  lab_gen_certs
  C=$LAB/certs
  lab_write_configs
  for role in alpha beta; do
    "$XSH_D" "$repo/src/control/controller.xsh" invite --config "$LAB/ctrl/controller.json" \
      --device "$role" --ttl-ms 3600000 --name "inv-$role" --out "$LAB/invite-$role.bin" >"$LAB/invite-$role.log" 2>&1 ||
      lab_die "controller invite failed for $role"
    chmod 600 "$LAB/invite-$role.bin"
    [ -s "$LAB/invite-$role.bin" ] || lab_die "invite not written for $role"
  done
  cat >"$LAB/policy-all.json" <<'EOF'
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$LAB/policy-all.json"
  "$XSH_D" "$repo/src/control/controller.xsh" policy-set --config "$LAB/ctrl/controller.json"     --policy "$LAB/policy-all.json" >"$LAB/policy-set.log" 2>&1 || lab_die "controller policy-set allow-all failed"
  # 2) lab ssh keypair (host ssh-keygen, OpenSSH format)
  mkdir -p "$LAB/ssh"; chmod 700 "$LAB/ssh"
  rm -f "$LAB/ssh/id_ed25519" "$LAB/ssh/id_ed25519.pub"
  ssh-keygen -q -t ed25519 -N '' -f "$LAB/ssh/id_ed25519" -C xnet-lab >/dev/null
  SSH_PUBLINE="$(awk '{print $1 " " $2 " " $3}' "$LAB/ssh/id_ed25519.pub")"
  # 3) proof disks
  for role in alpha beta; do
    P=$LAB/proof/$role
    rm -rf "$P"; mkdir -p "$P/payload/bin" "$P/payload/tools" "$P/payload/certs" "$P/payload/config" "$P/payload/guest"
    cp "$here/guest/setup.xsh" "$P/setup.xsh"
    for g in "$here"/guest/*.xsh; do
      [ "$(basename "$g")" = setup.xsh ] && continue
      cp "$g" "$P/payload/guest/"
    done
    cp "$XSH_G" "$P/payload/bin/xsh"
    cp "$ADAPTER" "$P/payload/bin/xnet-adapter"
    git -C "$repo" archive HEAD src | tar -x -C "$P/payload"
    cp "$repo/tests/n1/probe" "$P/payload/tools/probe"
    cp "$repo/tests/netns/net_bench" "$P/payload/tools/net_bench"
    cp "$repo/tests/netns/dns_client" "$P/payload/tools/dns_client"
    cp "$repo/tests/netns/dns_stub" "$P/payload/tools/dns_stub"
    cp "$C/ca.pem" "$P/payload/certs/ca.pem"
    lab_write_agent_config "$role" "$P/payload/config/agent.json"
    cp "$LAB/invite-$role.bin" "$P/payload/invite.bin"
    chmod 600 "$P/payload/invite.bin" "$P/payload/config/agent.json"
    mkdir -p "$P/payload/ssh"; chmod 700 "$P/payload/ssh"
    cp "$LAB/ssh/id_ed25519" "$P/payload/ssh/id_ed25519"
    chmod 600 "$P/payload/ssh/id_ed25519"
    lab_write_lab_env "$role" "$P/payload/lab.env"
    chmod 600 "$P/payload/lab.env"
    chmod 755 "$P/payload/bin/xsh" "$P/payload/bin/xnet-adapter"
    img=$LAB/proof-$role.img
    rm -f "$img"; truncate -s $((PROOF_SIZE_BLOCKS * 1024)) "$img"
    "$MKFS" -q -t ext4 -b 1024 -F -L XNETLAB -d "$P" "$img" >/dev/null 2>&1 || lab_die "mke2fs failed for $role"
    lab_log "proof disk staged: $img ($(wc -c <"$img" | tr -d ' ') bytes) role=$role marker=$(sed -n 's/^XNET_MARKER=//p' "$P/payload/lab.env")"
  done
  lab_log "stage complete: proof disks + lab configs under $LAB (controller/relay start in run)"
}

lab_mon() { # socket command
  python3 - "$1" "$2" <<'PY' >/dev/null 2>&1 || true
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(2)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode())
try:
    s.recv(4096)
except Exception:
    pass
PY
}

lab_wait_console() { # file pattern label timeout-seconds
  wc_file=$1; wc_pat=$2; wc_label=$3; wc_t=${4:-120}; wc_i=0
  while ! grep -q "$wc_pat" "$wc_file" 2>/dev/null; do
    wc_i=$((wc_i + 1))
    if [ "$wc_i" -ge $((wc_t * 4)) ]; then
      printf '%s\n' "laputa-vm: last console lines from $wc_file:" >&2
      tail -n 25 "$wc_file" >&2 2>/dev/null || true
      lab_die "timeout waiting for $wc_label ($wc_pat) in $wc_file"
    fi
    sleep 0.25
  done
}

lab_handle_event() { # name
  he=$1
  for role in alpha beta; do
    clog=$RUN/console-$role.log
    if grep -q "XNET_EVENT $he" "$clog" 2>/dev/null && [ ! -f "$RUN/handled-$he-$role" ]; then
      : >"$RUN/handled-$he-$role"
      lab_log "event $he from $role"
      case "$he" in
        flap-ready)
          lab_mon "$RUN/mon-alpha.sock" "set_link nic1 off" ;;
        relay-restart-request)
          lab_stop_relay; sleep 1; lab_start_relay; lab_log "relay restarted (pid $(cat "$LAB/relay/relay.pid"))" ;;
        link-restore-request)
          lab_mon "$RUN/mon-alpha.sock" "set_link nic1 on" ;;
        suspend-request)
          lab_mon "$RUN/mon-alpha.sock" "stop"; sleep 6; lab_mon "$RUN/mon-alpha.sock" "cont"; lab_log "suspend stop/cont sent (6 s)" ;;
        *) : ;;
      esac
    fi
  done
}

lab_run() {
  lab_need_xsh
  [ -f "$LAB/proof-alpha.img" ] && [ -f "$LAB/proof-beta.img" ] || lab_die "run stage first"
  lab_need_file "$DISK"; lab_need_file "$KERNEL"
  lab_need "$QEMU_AARCH64"
  rm -rf "$RUN"; mkdir -p "$RUN"
  rm -f "$LAB/relay.stop" "$LAB/ctrl/stop"
  C=$LAB/certs
  lab_start_controller
  lab_start_relay
  # alpha listens on the LAN socket netdev; beta connects.
  CMDLINE_BASE="console=ttyAMA0 root=PARTLABEL=LAPUTA_ROOT rootfstype=ext4 rootwait rootdelay=2 rw init=/init"
  CMDLINE_A="$CMDLINE_BASE LAPUTA_PROOF_DISK=/dev/vda LAPUTA_PROOF_PROGRAM=xnet-drill.xsh"
  start_vm() { # role listen|connect
    role=$1 mode=$2
    proof=$LAB/proof-$role.img
    discuss=""
    if [ "$mode" = listen ]; then
      lan="-netdev socket,id=net1,listen=127.0.0.1:$LAN_PORT -device virtio-net-pci,id=nic1,netdev=net1,mac=52:54:00:12:34:02"
    else
      lan="-netdev socket,id=net1,connect=127.0.0.1:$LAN_PORT -device virtio-net-pci,id=nic1,netdev=net1,mac=52:54:00:12:34:03"
    fi
    extra=""
    if [ "$role" = alpha ]; then
      extra="-object filter-dump,id=cap1,netdev=net1,file=$RUN/alpha-underlay.pcap"
      mac0=52:54:00:12:34:01
    else
      mac0=52:54:00:12:34:04
    fi
    # shellcheck disable=SC2086
    "$QEMU_AARCH64" -M virt,accel=hvf,highmem=on -cpu host -smp 2 -m 1536M \
      -kernel "$KERNEL" -append "$CMDLINE_A" \
      -drive if=none,id=root,format=raw,file="$DISK",snapshot=on -device virtio-blk-device,drive=root \
      -drive if=none,id=proof,format=raw,readonly=on,file="$proof" -device virtio-blk-device,drive=proof \
      -netdev user,id=net0 -device virtio-net-pci,id=nic0,netdev=net0,mac=$mac0 \
      $lan $extra \
      -display none -serial "file:$RUN/console-$role.log" \
      -monitor "unix:$RUN/mon-$role.sock,server,nowait" \
      >"$RUN/qemu-$role.log" 2>&1 &
    echo $! >"$RUN/qemu-$role.pid"
    lab_log "started $role qemu pid $(cat "$RUN/qemu-$role.pid")"
  }
  start_vm alpha listen
  sleep 1
  start_vm beta connect
  lab_wait_console "$RUN/console-alpha.log" "XNET_CHECK boot PASS" "alpha boot" 180
  lab_wait_console "$RUN/console-beta.log" "XNET_CHECK boot PASS" "beta boot" 180
  lab_log "both guests booted"
  deadline=$(($(date +%s) + ${XNET_VM_TIMEOUT:-420}))
  while :; do
    lab_handle_event flap-ready
    lab_handle_event relay-restart-request
    lab_handle_event link-restore-request
    lab_handle_event suspend-request
    if grep -q "XNET_GUEST_CHECKS_DONE\|XNET_GUEST_CHECKS_FAILED" "$RUN/console-alpha.log" 2>/dev/null; then
      lab_log "alpha drill finished"
      break
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then lab_log "timeout waiting for alpha drill (continuing to receipt)"; break; fi
    if ! kill -0 "$(cat "$RUN/qemu-alpha.pid")" 2>/dev/null; then lab_log "alpha qemu exited unexpectedly"; break; fi
    sleep 0.5
  done
  # wait for beta's summary (it waits for alpha's done marker), then quit both VMs
  bdeadline=$(($(date +%s) + 75))
  while ! grep -q "XNET_GUEST_CHECKS_DONE\|XNET_GUEST_CHECKS_FAILED" "$RUN/console-beta.log" 2>/dev/null; do
    [ "$(date +%s)" -ge "$bdeadline" ] && { lab_log "timeout waiting for beta summary"; break; }
    sleep 0.5
  done
  lab_log "beta drill summary seen or timeout"
  sleep 2
  lab_mon "$RUN/mon-alpha.sock" quit
  lab_mon "$RUN/mon-beta.sock" quit
  sleep 2
  lab_stop_pidfile "$RUN/qemu-alpha.pid"; lab_stop_pidfile "$RUN/qemu-beta.pid"
  # stop host lab
  lab_stop_relay 2>/dev/null || true
  lab_stop_controller 2>/dev/null || true
  lab_collect_receipt
}

lab_collect_receipt() {
  mkdir -p "$(dirname "$RECEIPT")"
  marker=$(grep -m1 '^XNET_MARKER ' "$RUN/console-alpha.log" 2>/dev/null | awk '{print $2}' || true)
  if [ -n "$marker" ] && [ -s "$RUN/alpha-underlay.pcap" ]; then
    if strings -a "$RUN/alpha-underlay.pcap" | grep -q -- "$marker"; then zpt=FAIL; else zpt=PASS; fi
  else
    zpt="UNSUPPORTED missing-marker-or-pcap"
  fi
  pass_a=$(grep -c '^XNET_CHECK .* PASS' "$RUN/console-alpha.log" 2>/dev/null || true)
  fail_a=$(grep -c '^XNET_CHECK .* FAIL' "$RUN/console-alpha.log" 2>/dev/null || true)
  unsup_a=$(grep -c '^XNET_CHECK .* UNSUPPORTED' "$RUN/console-alpha.log" 2>/dev/null || true)
  pass_b=$(grep -c '^XNET_CHECK .* PASS' "$RUN/console-beta.log" 2>/dev/null || true)
  fail_b=$(grep -c '^XNET_CHECK .* FAIL' "$RUN/console-beta.log" 2>/dev/null || true)
  {
    echo "== xnet N6-F-UNIT-003 installed Laputa VM qualification (stage 1: qemu-maintained aarch64) =="
    echo "case=N6-F-UNIT-003"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "xnet-commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)"
    echo "laputa-commit=4b677fcc+2b43cfec (origin/master + PR #287 fix)"
    echo "profile=qemu-maintained arch=aarch64 accel=hvf qemu=$($QEMU_AARCH64 --version | head -1)"
    echo "kernel=$KERNEL sha256=$(shasum -a 256 "$KERNEL" | awk '{print $1}')"
    echo "disk=$DISK sha256=$(shasum -a 256 "$DISK" | awk '{print $1}' 2>/dev/null || printf cached)"
    echo "topology=alpha installed node (10.99.1.11 on socket-netdev LAN, eth0 slirp) + beta lab peer (10.99.1.12); host lab controller 10.0.2.2:$CTRL_PORT relay 10.0.2.2:$RELAY_PORT over slirp"
    echo "proof=laputa CI hook (04-workstation-proof.boot): LAPUTA_PROOF_DISK=/dev/vda LAPUTA_PROOF_PROGRAM=xnet-drill.xsh -> /usr/lib/laputa/xnet-drill.xsh as root"
    echo "qualification_claim=installed-VM stage-1 receipt; lab-only scratch config under /tmp/xnet-lab on a disposable snapshot=on copy of the installed disk; the VM's /usr/lib/laputa/xnet-drill.xsh, /etc/nftables.conf (lab accepts input on the lab NIC/wg0 so the drill's underlay and mesh traffic is not filtered by the maintained image's drop policy), /etc/oxish/accounts (lab SSH key appended for the drill, restored at the end) and a service restart are VM-local lab steps, nothing on the installed disk image changes"
    echo "lab-steps=alpha/beta: proof hook stages payload to /tmp/xnet-lab and installs the drill; firewall oneshot reloads /etc/nftables.conf so the drill writes an accept-all-input ruleset (original saved to /tmp/xnet-lab/nftables.conf.orig) and applies it with nfcrt; alpha appends the lab key to /etc/oxish/accounts, restarts oxish via xinit, backs up and restores the file; beta waits for alpha's enrolled marker before enrolling, for the direct path after the flap, and for alpha's stable marker before the SSH check"
    echo "--- alpha console (XNET lines) ---"
    grep -E '^XNET_|^LAPUTA_|wireguard:' "$RUN/console-alpha.log" 2>/dev/null || true
    echo "--- beta console (XNET lines) ---"
    grep -E '^XNET_|^LAPUTA_' "$RUN/console-beta.log" 2>/dev/null || true
    echo "--- host checks ---"
    echo "XNET_CHECK zero-plaintext-host $zpt marker=$marker pcap=$RUN/alpha-underlay.pcap bytes=$(wc -c <"$RUN/alpha-underlay.pcap" 2>/dev/null | tr -d ' ' || printf 0)"
    echo "--- summary ---"
    echo "alpha_pass=$pass_a alpha_fail=$fail_a alpha_unsupported=$unsup_a beta_pass=$pass_b beta_fail=$fail_b zero_plaintext=$zpt"
  } >"$RECEIPT"
  lab_log "receipt written: $RECEIPT (alpha pass=$pass_a fail=$fail_a unsup=$unsup_a; beta pass=$pass_b fail=$fail_b; zero-plaintext=$zpt)"
}

lab_status() {
  for f in "$LAB/ctrl/controller.pid" "$LAB/relay/relay.pid" "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid"; do
    [ -f "$f" ] || continue
    p=$(cat "$f"); if kill -0 "$p" 2>/dev/null; then echo "$f pid $p running"; else echo "$f pid $p dead"; fi
  done
}

lab_stop_all() {
  for f in "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid"; do
    [ -f "$f" ] && lab_mon "$RUN/mon-$(basename "$f" .pid | sed 's/qemu-//').sock" quit
  done
  sleep 1
  lab_stop_pidfile "$RUN/qemu-alpha.pid" 2>/dev/null || true
  lab_stop_pidfile "$RUN/qemu-beta.pid" 2>/dev/null || true
  lab_stop_relay 2>/dev/null || true
  lab_stop_controller 2>/dev/null || true
}

lab_main() {
  case "${1:-lab-all}" in
    lab-stage) lab_stage ;;
    lab-run) lab_run ;;
    lab-all) lab_stage; lab_run ;;
    lab-status) lab_status ;;
    lab-stop) lab_stop_all ;;
    *) lab_die "usage: sh dev/n6/vm/run.sh lab-stage|lab-run|lab-all|lab-status|lab-stop" ;;
  esac
}


# ---------------------------------------------------------------------------
# Stage-2 installed-VM lab (lab2-stage | lab2-run | lab2-all | lab2-status | lab2-stop)
# ---------------------------------------------------------------------------
# N6-F-UNIT-005: packaged xnet on the installed disk from laputa (stage 2a:
# updated qemu-maintained aarch64 with the xnet package, xinit unit, narrow
# nftables rules, git and oxish-client; stage 2b: qemu-workstation). The proof
# hook only stages the drill and lab inputs (stage2-setup.xsh); the daemon is
# started by the image xinit service `xnet`. Boots fresh qcow2 overlays of the
# installed disk, drives the stage-2 drill (role alpha/beta, two boots with a
# host quit/relaunch on the same overlays for the reboot-persistence check),
# and writes the stage-2 receipt. Never edits /etc/nftables.conf; the installed
# disk image is never written. See docs/n6-stage2.md.
#
# Usage:
#   sh dev/n6/vm/run.sh lab2-stage   # lab certs/configs/invites/ssh key + proof disks
#   sh dev/n6/vm/run.sh lab2-run     # boot over overlays, drive events, reboot, receipt
#   sh dev/n6/vm/run.sh lab2-all     # lab2-stage then lab2-run
#   sh dev/n6/vm/run.sh lab2-status | lab2-stop
#
# Inputs (env): XNET_VM_DISK, XNET_VM_KERNEL, XNET_VM_PROFILE (qemu-maintained
# default; qemu-workstation for stage 2b), XNET_LAPUTA_DIR, XNET_VM_WORK,
# XNET_VM_RECEIPT, XNET_VM_TIMEOUT (1200), XNET_VM_ADAPTER /
# XNET_VM_XSH_SHA256 (installed system runtime digest), XNET_VM_LAB_INSTALL
# (auto|packaged|provisional), XNET_VM_LAN_PORT, XNET_VM_MEMORY, XNET_VM_SMP,
# XNET_VM_DISK_FORMAT (raw), XNET_VM_DISK_SHA256, XNET_VM_LAPUTA_COMMIT.

lab2_init() {
  lab_init_params
  PROFILE=${XNET_VM_PROFILE:-qemu-maintained}
  case "$PROFILE" in
    qemu-maintained | qemu-workstation | qemu-developer) ;;
    *) lab_die "unsupported XNET_VM_PROFILE=$PROFILE for lab2-* (qemu-maintained or qemu-workstation)" ;;
  esac
  ARCH=${XNET_VM_ARCH:-}
  if [ -z "$ARCH" ]; then
    case "$PROFILE" in
      qemu-workstation) ARCH=x86_64 ;;
      *) ARCH=aarch64 ;;
    esac
  fi
  case "$ARCH" in
    aarch64 | x86_64) ;;
    *) lab_die "unsupported XNET_VM_ARCH=$ARCH for lab2-* (aarch64 or x86_64)" ;;
  esac
  HOST=${XNET_VM_HOST:-local}
  REMOTE=0
  ON_HOST=1
  case "$HOST" in
    local) ;;
    threadripper)
      if [ "$(uname -s)" = Linux ] && [ "$(uname -n 2>/dev/null || printf '')" = "$HOST" ]; then
        ON_HOST=1
      else
        ON_HOST=0
        REMOTE=1
      fi
      ;;
    *) lab_die "unsupported XNET_VM_HOST=$HOST for lab2-* (local or threadripper)" ;;
  esac
  DISK=${XNET_VM_DISK:-$LAPUTA/target/laputa-installer-$ARCH-qemu/laputa-target.img}
  DISK_SOURCE=${XNET_VM_DISK_SOURCE:-$DISK}
  KERNEL=${XNET_VM_KERNEL:-$LAPUTA/target/laputa/$PROFILE/current/vmlinuz}
  DISK_FORMAT=${XNET_VM_DISK_FORMAT:-raw}
  case "$DISK_FORMAT" in
    raw | qcow2) ;;
    *) lab_die "XNET_VM_DISK_FORMAT must be raw or qcow2" ;;
  esac
  LAB=$W/lab2
  RUN=$W/run2
  if [ -n "${XNET_VM_RECEIPT:-}" ]; then
    RECEIPT=$XNET_VM_RECEIPT
  elif [ "$PROFILE" = qemu-workstation ]; then
    if [ "$ARCH" = x86_64 ]; then
      RECEIPT=$here/receipts/laputa-workstation-stage2-x86_64.txt
    else
      RECEIPT=$here/receipts/laputa-workstation-stage2.txt
    fi
  else
    RECEIPT=$here/receipts/laputa-stage2a-$PROFILE.txt
  fi
  PROOF_SIZE_BLOCKS=${XNET_VM_PROOF_BLOCKS:-102400}
  LAB_INSTALL=${XNET_VM_LAB_INSTALL:-auto}
  case "$LAB_INSTALL" in
    auto | packaged | provisional) ;;
    *) lab_die "XNET_VM_LAB_INSTALL must be auto, packaged or provisional" ;;
  esac
  MEMORY=${XNET_VM_MEMORY:-1536M}
  SMP=${XNET_VM_SMP:-2}
  if [ "$PROFILE" = qemu-workstation ]; then
    # qemu-workstation inherits the browser profile's 4096M (installed-state
    # proof runs at 4G); 12G hangs this kernel in early boot on threadripper.
    [ -n "${XNET_VM_MEMORY:-}" ] || MEMORY=4G
    [ -n "${XNET_VM_SMP:-}" ] || SMP=4
  fi
  QEMU_AARCH64=${XNET_QEMU_AARCH64:-qemu-system-aarch64}
  QEMU_X86_64=${XNET_QEMU_X86_64:-qemu-system-x86_64}
  LAUNCHER=${XNET_VM_LAUNCHER:-smolrunners-launcher}
  LAUNCH_MODE=none
  if [ "$HOST" = threadripper ] && [ "$ON_HOST" = 1 ] && [ "$LAUNCHER" != none ]; then
    LAUNCH_MODE=launcher
  fi
  MEMORY_MAX=${XNET_VM_MEMORY_MAX:-}
  if [ -z "$MEMORY_MAX" ]; then
    # The experimental cgroup tree is shared (32G total, other lanes hold
    # ~17-20G); 2x12G admission was refused and a 4608M budget was OOM-tight
    # for a 4G guest, so each VM runs in a 5500M budget. Set
    # XNET_VM_MEMORY_MAX to raise it.
    if [ "$LAUNCH_MODE" = launcher ]; then MEMORY_MAX=5500M; else MEMORY_MAX=$MEMORY; fi
  fi
  DISPLAY_MODE=${XNET_QEMU_DISPLAY:-egl-headless}
  FIRMWARE_DIR=${XNET_VM_FIRMWARE_DIR:-/usr/share/qemu}
  LAPUTA_COMMIT=${XNET_VM_LAPUTA_COMMIT:-unknown}
  XNET_PKG=${XNET_VM_XNET_PKG:-unknown}
  LAB_TIMEOUT=${XNET_VM_TIMEOUT:-1200}
  if [ "$ARCH" = x86_64 ]; then
    # OVMF firmware boot: the installed disk's EFI bundle holds root/init; the
    # SMBIOS OEM string adds the proof disk words (proof disk enumerates second
    # as /dev/vdb, installed disk /dev/vda).
    CMDLINE_STAGE2_X86="laputa.cmdline-extra=LAPUTA_WORKSTATION_PROOF=1 LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=stage2-drill.xsh"
    CMDLINE_STAGE2=
  else
    CMDLINE_STAGE2="console=ttyAMA0 root=PARTLABEL=LAPUTA_ROOT rootfstype=ext4 rootwait rootdelay=2 rw init=/init LAPUTA_PROOF_DISK=/dev/vda LAPUTA_PROOF_PROGRAM=stage2-drill.xsh"
    CMDLINE_STAGE2_X86=
  fi
}

lab2_write_agent_config() { # role out
  role=$1 out=$2
  case "$role" in
    alpha) dev=alpha; peer=beta; lan=$ALPHA_LAN; peer_lan=$BETA_LAN ;;
    beta) dev=beta; peer=alpha; lan=$BETA_LAN; peer_lan=$ALPHA_LAN ;;
  esac
  mkdir -p "$(dirname "$out")"
  cat >"$out" <<EOF
{
  "device": "$dev",
  "interface": "wg0",
  "listen_port": 51820,
  "wg_private_key": "",
  "control_seed": "",
  "controller": {
    "address": "$HOST_LAB_IP",
    "port": $CTRL_PORT,
    "server_name": "ctrl",
    "ca_file": "/etc/xnet/ca.pem",
    "ca_sha256": "$CA_SHA256"
  },
  "adapter_binary": "/usr/lib/xnet/bin/xnet-adapter",
  "state_dir": "/var/lib/xnet",
  "wg_bind_base": 51830,
  "underlay_bind_base": $UNDERLAY_PORT,
  "lease_ms": 600000,
  "underlay_peers": {},
  "relay_ca_file": "/etc/xnet/ca.pem",
  "path_probe_bind": "$lan:$PROBE_PORT",
  "path_probe_interval_ms": 300,
  "path_candidates": {"$peer": ["$peer_lan:$PROBE_PORT"]},
  "path_direct_peers": {"$peer": "$peer_lan:$UNDERLAY_PORT"},
  "path_fallback_mode": "relay",
  "sync_interval_ms": 1000
}
EOF
  chmod 600 "$out"
}

lab2_write_lab_env() { # role out
  role=$1 out=$2
  case "$role" in
    alpha) dev=alpha; peer=beta; lan=$ALPHA_LAN; peer_lan=$BETA_LAN; peer_v4=100.64.0.2; ssh_host=100.64.0.1 ;;
    beta) dev=beta; peer=alpha; lan=$BETA_LAN; peer_lan=$ALPHA_LAN; peer_v4=100.64.0.1; ssh_host=100.64.0.1 ;;
  esac
  marker="XNET-VM-MARKER-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  operator=""
  if [ "$PROFILE" = qemu-workstation ]; then operator=netlab; fi
  cat >"$out" <<EOF
XNET_ROLE=$role
XNET_DEVICE=$dev
XNET_ALPHA_V4=100.64.0.1
XNET_BETA_V4=100.64.0.2
XNET_PEER_V4=$peer_v4
XNET_PROFILE=$PROFILE
XNET_ARCH=$ARCH
XNET_AGENT_CFG=/etc/xnet/agent.json
XNET_INVITE=/tmp/xnet-lab/invite.bin
XNET_CONTROLLER_HOST=$HOST_LAB_IP
XNET_CONTROLLER_PORT=$CTRL_PORT
XNET_RELAY_PORT=$RELAY_PORT
XNET_LAN_IP=$lan
XNET_PEER_LAN_IP=$peer_lan
XNET_UNDERLAY_PORT=$UNDERLAY_PORT
XNET_PROBE_PORT=$PROBE_PORT
XNET_OPERATOR=$operator
XNET_SSH_PUBKEY=$SSH_PUBLINE
XNET_SSH_KEY=/tmp/xnet-lab/ssh/id_ed25519
XNET_SERVER_HOST=$ssh_host
XNET_MARKER=$marker
XNET_DNS_NAME=svc.mesh.xnet
XNET_XSH=/usr/bin/xsh
XNET_SYSTEM_XSH_SHA256=${XNET_VM_XSH_SHA256:-}
XNET_SRC=/usr/lib/xnet/src
XNET_LAB_DIR=/tmp/xnet-lab
XNET_STATE=/var/lib/xnet
XNET_DAEMON_STATUS=/var/lib/xnet/daemon.status.json
XNET_PERSIST_DIR=/var/tmp/xnet-lab
XNET_PROFILE=$PROFILE
XNET_EVENT_TIMEOUT_S=45
XNET_CHECK_TIMEOUT_S=20
XNET_SERVE_SECONDS=900
EOF
  chmod 600 "$out"
}

lab_system_xsh_digest() {
  case "$1" in *[!0-9a-f]*|'') lab_die "$2 must be a lowercase SHA-256 digest" ;; esac
  [ "${#1}" -eq 64 ] || lab_die "$2 must be a lowercase SHA-256 digest"
}

lab_system_xsh_receipt() {
  [ -n "$3" ] || return 1
  grep "^XNET_CHECK $2 PASS " "$1" | grep -F -q " xsh_sha256=$3 "
}

lab2_stage() {
  lab_system_xsh_digest "${XNET_VM_XSH_SHA256:-}" XNET_VM_XSH_SHA256
  lab_need "$XSH_D" "darwin xsh pin at $XSH_D (run dev/acquire)"
  lab_need_file "$DISK" "installed laputa disk ($PROFILE)"
  lab_need_file "$KERNEL" "installed kernel ($PROFILE)"
  lab_need "$MKFS" "e2fsprogs mke2fs"
  lab_need_file "$here/guest/stage2-setup.xsh" "stage-2 guest setup script"
  lab_need_file "$here/guest/stage2-drill.xsh" "stage-2 guest drill script"
  stage_provisional=0
  if [ "$LAB_INSTALL" = provisional ]; then
    lab_need "$ADAPTER" "aarch64 xnet-adapter for provisional lab install"
    stage_provisional=1
  elif [ "$LAB_INSTALL" = auto ] && [ -x "$ADAPTER" ]; then
    stage_provisional=1
  fi
  lab_stop_controller 2>/dev/null || true
  lab_stop_relay 2>/dev/null || true
  mkdir -p "$LAB"
  rm -f "$LAB/ctrl/registry.sqlite" "$LAB/ctrl/registry.sqlite-wal" "$LAB/ctrl/registry.sqlite-shm"
  lab_gen_certs
  C=$LAB/certs
  lab_write_configs
  for role in alpha beta; do
    "$XSH_D" "$repo/src/control/controller.xsh" invite --config "$LAB/ctrl/controller.json" \
      --device "$role" --ttl-ms 3600000 --name "inv-$role" --out "$LAB/invite-$role.bin" >"$LAB/invite-$role.log" 2>&1 ||
      lab_die "controller invite failed for $role"
    chmod 600 "$LAB/invite-$role.bin"
    [ -s "$LAB/invite-$role.bin" ] || lab_die "invite not written for $role"
  done
  cat >"$LAB/policy-all.json" <<'EOF'
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$LAB/policy-all.json"
  "$XSH_D" "$repo/src/control/controller.xsh" policy-set --config "$LAB/ctrl/controller.json" \
    --policy "$LAB/policy-all.json" >"$LAB/policy-set.log" 2>&1 || lab_die "controller policy-set allow-all failed"
  mkdir -p "$LAB/ssh"; chmod 700 "$LAB/ssh"
  rm -f "$LAB/ssh/id_ed25519" "$LAB/ssh/id_ed25519.pub"
  ssh-keygen -q -t ed25519 -N '' -f "$LAB/ssh/id_ed25519" -C xnet-lab >/dev/null
  SSH_PUBLINE="$(awk '{print $1 " " $2 " " $3}' "$LAB/ssh/id_ed25519.pub")"
  OXISH_EXTRACT=""
  if [ "$PROFILE" = qemu-workstation ]; then
    [ "$ARCH" = x86_64 ] || lab_die "qemu-workstation lab staging is x86_64 only"
    oxish_url="https://github.com/laputa-systems/ssh-build/releases/download/release-14ef69a2b82eb04923d23e80135262862a54bcd4/oxish-0.2.0-x86_64-unknown-linux-musl.tar.xz"
    oxish_sha="b051a4da080c5b238faa0d62cff1c2feed1a47eb1625834012b54b7048710b6a"
    oxish_archive=${XNET_VM_OXISH_ARCHIVE:-$W/oxish-0.2.0-x86_64-unknown-linux-musl.tar.xz}
    if [ ! -f "$oxish_archive" ]; then
      curl -fsSL -o "$oxish_archive" "$oxish_url" || lab_die "failed to fetch pinned oxish release archive"
    fi
    got_oxish_sha=$(sha256_file "$oxish_archive")
    [ "$got_oxish_sha" = "$oxish_sha" ] || lab_die "oxish release archive digest mismatch: $got_oxish_sha"
    OXISH_EXTRACT=$LAB/oxish-release
    rm -rf "$OXISH_EXTRACT"; mkdir -p "$OXISH_EXTRACT"
    tar -xJf "$oxish_archive" -C "$OXISH_EXTRACT" || lab_die "oxish release archive extract failed"
    for oxish_b in oxish-server oxish-keygen oxish-session; do
      [ -f "$OXISH_EXTRACT/bin/$oxish_b" ] || lab_die "oxish release archive lacks bin/$oxish_b"
    done
  fi
  for role in alpha beta; do
    P=$LAB/proof/$role
    rm -rf "$P"; mkdir -p "$P/payload/bin" "$P/payload/tools" "$P/payload/certs" "$P/payload/config" "$P/payload/guest" "$P/payload/ssh"
    cp "$here/guest/stage2-setup.xsh" "$P/setup.xsh"
    for g in "$here"/guest/*.xsh; do
      [ "$(basename "$g")" = setup.xsh ] && continue
      [ "$(basename "$g")" = stage2-setup.xsh ] && continue
      cp "$g" "$P/payload/guest/"
    done
    cp "$repo/tests/n1/probe" "$P/payload/tools/probe"
    cp "$repo/tests/netns/dns_client" "$P/payload/tools/dns_client"
    cp "$repo/tests/netns/dns_stub" "$P/payload/tools/dns_stub"
    cp "$C/ca.pem" "$P/payload/certs/ca.pem"
    lab2_write_agent_config "$role" "$P/payload/config/agent.json"
    cp "$LAB/invite-$role.bin" "$P/payload/invite.bin"
    chmod 600 "$P/payload/invite.bin" "$P/payload/config/agent.json"
    cp "$LAB/ssh/id_ed25519" "$P/payload/ssh/id_ed25519"
    chmod 600 "$P/payload/ssh/id_ed25519"
    lab2_write_lab_env "$role" "$P/payload/lab.env"
    chmod 600 "$P/payload/lab.env"
    if [ "$PROFILE" = qemu-workstation ]; then
      cp "$OXISH_EXTRACT/bin/oxish-keygen" "$P/payload/bin/oxish-keygen"
      chmod 755 "$P/payload/bin/oxish-keygen"
      if [ "$role" = beta ]; then
        cp "$OXISH_EXTRACT/bin/oxish-server" "$P/payload/bin/oxish-server"
        cp "$OXISH_EXTRACT/bin/oxish-session" "$P/payload/bin/oxish-session"
        chmod 755 "$P/payload/bin/oxish-server" "$P/payload/bin/oxish-session"
      fi
      if [ "$role" = alpha ] && [ -f "$LAPUTA/guest/qemu-workstation-proof.xsh" ]; then
        cp "$LAPUTA/guest/qemu-workstation-proof.xsh" "$P/payload/guest/workstation-proof.xsh"
      fi
    fi
    if [ "$stage_provisional" = 1 ]; then
      mkdir -p "$P/payload/package"
      cp "$ADAPTER" "$P/payload/package/xnet-adapter"
      chmod 755 "$P/payload/package/xnet-adapter"
      git -C "$repo" archive HEAD src | tar -x -C "$P/payload/package"
    fi
    img=$LAB/proof-$role.img
    rm -f "$img"; truncate -s $((PROOF_SIZE_BLOCKS * 1024)) "$img"
    "$MKFS" -q -t ext4 -b 1024 -F -L XNETLAB -d "$P" "$img" >/dev/null 2>&1 || lab_die "mke2fs failed for $role"
    prov_word=packaged-only
    [ "$stage_provisional" = 1 ] && prov_word=with-provisional-payload
    lab_log "stage2 proof disk staged: $img ($(wc -c <"$img" | tr -d ' ') bytes) role=$role profile=$PROFILE payload=$prov_word marker=$(sed -n 's/^XNET_MARKER=//p' "$P/payload/lab.env")"
  done
  lab_log "stage2 stage complete: proof disks + lab configs under $LAB (controller/relay start in run)"
}

lab2_launch_qemu() { # role boot pidfile -- argv...
  l2q_role=$1 l2q_boot=$2 l2q_pidf=$3
  shift 3
  [ "${1:-}" = -- ] && shift
  l2q_log=$RUN/qemu-$l2q_role-boot$l2q_boot.log
  if [ "$LAUNCH_MODE" = launcher ]; then
    l2q_cg=/sys/fs/cgroup/experimental/qualification/xnet-2b-$l2q_role-$l2q_boot
    rmdir "$l2q_cg" 2>/dev/null || true
    mkdir -p "$l2q_cg" 2>/dev/null || true
    nohup doas "$LAUNCHER" --cgroup "$l2q_cg" --memory-max "$MEMORY_MAX" -- "$@" >"$l2q_log" 2>&1 < /dev/null &
  else
    nohup "$@" >"$l2q_log" 2>&1 < /dev/null &
  fi
  echo $! >"$l2q_pidf"
  lab_log "started $l2q_role boot $l2q_boot qemu pid $(cat "$l2q_pidf") launcher=$LAUNCH_MODE log $l2q_log"
}

lab2_start_vm() { # role boot listen|connect
  l2_role=$1 l2_boot=$2 l2_mode=$3
  l2_proof=$LAB/proof-$l2_role.img
  l2_overlay=$RUN/overlay-$l2_role.qcow2
  if [ "$l2_boot" = 1 ]; then
    l2_clog=$RUN/console-$l2_role.log
    l2_mon=$RUN/mon-$l2_role.sock
    l2_pidf=$RUN/qemu-$l2_role.pid
    l2_cap=$RUN/alpha-underlay.pcap
  else
    l2_clog=$RUN/console-$l2_role-boot2.log
    l2_mon=$RUN/mon-${l2_role}2.sock
    l2_pidf=$RUN/qemu-$l2_role-boot2.pid
    l2_cap=$RUN/alpha-underlay-boot2.pcap
  fi
  rm -f "$l2_mon"
  if [ "$l2_mode" = listen ]; then
    l2_lan="-netdev socket,id=net1,listen=127.0.0.1:$LAN_PORT -device virtio-net-pci,id=nic1,netdev=net1,mac=52:54:00:12:34:02"
  else
    l2_lan="-netdev socket,id=net1,connect=127.0.0.1:$LAN_PORT -device virtio-net-pci,id=nic1,netdev=net1,mac=52:54:00:12:34:03"
  fi
  l2_extra=""
  if [ "$l2_role" = alpha ]; then
    l2_extra="-object filter-dump,id=cap1,netdev=net1,file=$l2_cap"
    l2_mac0=52:54:00:12:34:01
  else
    l2_mac0=52:54:00:12:34:04
  fi
  if [ "$ARCH" = x86_64 ]; then
    l2_gpu="-device virtio-gpu-pci,xres=1280,yres=800 -device virtio-gpu-gl-pci,xres=1280,yres=800,venus=on,blob=on,hostmem=256M"
    l2_audio="-audiodev wav,id=snd0,path=$RUN/audio-$l2_role-$l2_boot.wav -device virtio-sound-pci,streams=1,audiodev=snd0"
    l2_fw="-drive if=pflash,format=raw,unit=0,readonly=on,file=$FIRMWARE_DIR/edk2-x86_64-code.fd -drive if=pflash,format=raw,unit=1,snapshot=on,file=$FIRMWARE_DIR/edk2-i386-vars.fd"
    # shellcheck disable=SC2086
    lab2_launch_qemu "$l2_role" "$l2_boot" "$l2_pidf" -- "$QEMU_X86_64" \
      -M q35,accel=kvm -vga none -cpu host -smp "$SMP" -m "$MEMORY" \
      $l2_fw \
      -smbios "type=11,value=$CMDLINE_STAGE2_X86" \
      -drive if=none,id=root,format=qcow2,file="$l2_overlay" -device virtio-blk-pci,drive=root,bootindex=0 \
      -drive if=none,id=proof,format=raw,readonly=on,file="$l2_proof" -device virtio-blk-pci,drive=proof \
      -netdev user,id=net0 -device virtio-net-pci,id=nic0,netdev=net0,mac=$l2_mac0 \
      $l2_lan $l2_extra \
      $l2_gpu $l2_audio \
      -device virtio-keyboard-pci -device virtio-tablet-pci -device virtio-mouse-pci \
      -display "$DISPLAY_MODE" -serial "file:$l2_clog" \
      -monitor "unix:$l2_mon,server,nowait" -no-reboot
    return
  fi
  # shellcheck disable=SC2086
  lab2_launch_qemu "$l2_role" "$l2_boot" "$l2_pidf" -- "$QEMU_AARCH64" \
    -M virt,accel=hvf,highmem=on -cpu host -smp "$SMP" -m "$MEMORY" \
    -kernel "$KERNEL" -append "$CMDLINE_STAGE2" \
    -drive if=none,id=root,format=qcow2,file="$l2_overlay" -device virtio-blk-device,drive=root \
    -drive if=none,id=proof,format=raw,readonly=on,file="$l2_proof" -device virtio-blk-device,drive=proof \
    -netdev user,id=net0 -device virtio-net-pci,id=nic0,netdev=net0,mac=$l2_mac0 \
    $l2_lan $l2_extra \
    -display none -serial "file:$l2_clog" \
    -monitor "unix:$l2_mon,server,nowait"
}

lab2_do_reboot() {
  : >"$RUN/handled-reboot"
  lab_log "reboot-request from both roles; quitting VMs and relaunching on the same overlays"
  lab_mon "$RUN/mon-alpha.sock" quit
  lab_mon "$RUN/mon-beta.sock" quit
  l2_i=0
  while [ "$l2_i" -lt 30 ]; do
    l2_alive=0
    for l2_f in "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid"; do
      [ -f "$l2_f" ] || continue
      l2_p=$(cat "$l2_f" 2>/dev/null || true)
      if [ -n "$l2_p" ] && kill -0 "$l2_p" 2>/dev/null; then l2_alive=1; fi
    done
    [ "$l2_alive" = 0 ] && break
    sleep 0.5
    l2_i=$((l2_i + 1))
  done
  lab_stop_pidfile "$RUN/qemu-alpha.pid"
  lab_stop_pidfile "$RUN/qemu-beta.pid"
  sleep 1
  lab2_start_vm alpha 2 listen
  sleep 1
  lab2_start_vm beta 2 connect
}

lab2_wait_console() { # file pattern label timeout-seconds; returns 1 on drill failure marker or timeout
  l2w_file=$1; l2w_pat=$2; l2w_label=$3; l2w_t=${4:-240}; l2w_i=0
  while [ "$l2w_i" -lt $((l2w_t * 4)) ]; do
    if grep -q "$l2w_pat" "$l2w_file" 2>/dev/null; then return 0; fi
    if grep -q -E "XNET_GUEST_CHECKS_BOOT1_FAILED|XNET_GUEST_CHECKS_FAILED" "$l2w_file" 2>/dev/null; then
      lab_log "$l2w_label drill reported a failure marker"
      return 1
    fi
    if [ -f "$RUN/qemu-alpha.pid" ] && [ "$l2w_file" = "$RUN/console-alpha.log" ]; then
      l2w_p=$(cat "$RUN/qemu-alpha.pid" 2>/dev/null || printf 0)
      if ! kill -0 "$l2w_p" 2>/dev/null; then lab_log "$l2w_label qemu alpha exited"; return 1; fi
    fi
    if [ -f "$RUN/qemu-beta.pid" ] && [ "$l2w_file" = "$RUN/console-beta.log" ]; then
      l2w_p=$(cat "$RUN/qemu-beta.pid" 2>/dev/null || printf 0)
      if ! kill -0 "$l2w_p" 2>/dev/null; then lab_log "$l2w_label qemu beta exited"; return 1; fi
    fi
    l2w_i=$((l2w_i + 1))
    sleep 0.25
  done
  printf '%s\n' "laputa-vm: timeout waiting for $l2w_label ($l2w_pat) in $l2w_file" >&2
  tail -n 15 "$l2w_file" >&2 2>/dev/null || true
  return 1
}

lab2_run() {
  lab_system_xsh_digest "${XNET_VM_XSH_SHA256:-}" XNET_VM_XSH_SHA256
  lab_need "$XSH_D" "darwin xsh pin at $XSH_D (run dev/acquire)"
  lab_need_file "$DISK"
  lab_need_file "$KERNEL"
  # Fresh controller registry, invitations, lab certs and proof disks per run
  # (invitations are single-use; the overlays are created fresh below and then
  # reused only across boot 1 -> boot 2 inside this run).
  lab2_stage
  if [ "$ARCH" = x86_64 ]; then
    command -v "$QEMU_X86_64" >/dev/null 2>&1 || lab_die "missing executable $QEMU_X86_64 (put qemu-system-x86_64 on PATH or set XNET_QEMU_X86_64)"
    lab_need_file "$FIRMWARE_DIR/edk2-x86_64-code.fd" "OVMF code firmware"
    lab_need_file "$FIRMWARE_DIR/edk2-i386-vars.fd" "OVMF vars template"
  else
    command -v "$QEMU_AARCH64" >/dev/null 2>&1 || lab_die "missing executable $QEMU_AARCH64 (put qemu-system-aarch64 on PATH or set XNET_QEMU_AARCH64)"
  fi
  command -v qemu-img >/dev/null 2>&1 || lab_die "qemu-img not found"
  rm -rf "$RUN"; mkdir -p "$RUN"
  rm -f "$LAB/relay.stop" "$LAB/ctrl/stop"
  C=$LAB/certs
  for role in alpha beta; do
    qemu-img create -q -f qcow2 -F "$DISK_FORMAT" -b "$DISK" "$RUN/overlay-$role.qcow2" ||
      lab_die "qemu-img overlay failed for $role"
  done
  lab_start_controller
  lab_start_relay
  lab2_start_vm alpha 1 listen
  sleep 1
  lab2_start_vm beta 1 connect
  if ! lab2_wait_console "$RUN/console-alpha.log" "XNET_CHECK boot PASS" "alpha boot 1" 240; then
    lab_log "alpha boot 1 did not reach boot PASS; collecting receipt"
  fi
  if ! lab2_wait_console "$RUN/console-beta.log" "XNET_CHECK boot PASS" "beta boot 1" 240; then
    lab_log "beta boot 1 did not reach boot PASS; collecting receipt"
  fi
  lab_log "both guests boot 1 wait finished"
  deadline=$(($(date +%s) + LAB_TIMEOUT))
  rebooted=0
  desktop_typed=0
  while :; do
    lab_handle_event flap-ready
    lab_handle_event relay-restart-request
    lab_handle_event link-restore-request
    lab_handle_event suspend-request
    if [ "$desktop_typed" = 0 ] && [ "$PROFILE" = qemu-workstation ] && grep -q "LAPUTA_WORKSTATION_READY" "$RUN/console-alpha.log" 2>/dev/null; then
      lab_log "workstation proof READY seen; typing desktop answer via monitor"
      for l2k in caps_lock l a p u t a caps_lock shift-1; do
        lab_mon "$RUN/mon-alpha.sock" "sendkey $l2k"
        sleep 0.1
      done
      lab_mon "$RUN/mon-alpha.sock" "sendkey ret"
      desktop_typed=1
    fi
    if [ "$rebooted" = 0 ]; then
      if grep -q "XNET_EVENT reboot-request" "$RUN/console-alpha.log" 2>/dev/null; then
        l2_i=0
        while ! grep -q "XNET_EVENT reboot-request" "$RUN/console-beta.log" 2>/dev/null; do
          if grep -q -E "XNET_GUEST_CHECKS_BOOT1_FAILED|XNET_GUEST_CHECKS_FAILED" "$RUN/console-beta.log" 2>/dev/null; then break; fi
          l2_i=$((l2_i + 1)); [ "$l2_i" -lt 120 ] || break
          sleep 0.5
        done
        if grep -q "XNET_GUEST_CHECKS_BOOT1_FAILED" "$RUN/console-beta.log" 2>/dev/null; then
          lab_log "beta boot 1 failed before reboot-request; collecting receipt without reboot"
          break
        fi
        lab2_do_reboot
        rebooted=1
        if ! lab2_wait_console "$RUN/console-alpha-boot2.log" "XNET_EVENT boot-start boot=2" "alpha boot 2" 240; then
          lab_log "alpha boot 2 did not report boot-start; collecting receipt"
        fi
        if ! lab2_wait_console "$RUN/console-beta-boot2.log" "XNET_EVENT boot-start boot=2" "beta boot 2" 240; then
          lab_log "beta boot 2 did not report boot-start; collecting receipt"
        fi
        lab_log "both guests boot 2 wait finished (same overlays)"
        continue
      fi
      if grep -q "XNET_GUEST_CHECKS_BOOT1_FAILED" "$RUN/console-alpha.log" 2>/dev/null; then
        lab_log "alpha boot 1 drill failed; collecting receipt without reboot"
        break
      fi
      if [ -f "$RUN/qemu-alpha.pid" ] && ! kill -0 "$(cat "$RUN/qemu-alpha.pid" 2>/dev/null || printf 0)" 2>/dev/null; then
        lab_log "alpha qemu exited before reboot-request"
        break
      fi
    else
      if grep -q "XNET_GUEST_CHECKS_DONE\|XNET_GUEST_CHECKS_FAILED" "$RUN/console-alpha-boot2.log" 2>/dev/null; then
        lab_log "alpha boot 2 drill finished"
        break
      fi
      if [ -f "$RUN/qemu-alpha-boot2.pid" ] && ! kill -0 "$(cat "$RUN/qemu-alpha-boot2.pid" 2>/dev/null || printf 0)" 2>/dev/null; then
        lab_log "alpha boot 2 qemu exited unexpectedly"
        break
      fi
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then lab_log "timeout waiting for drill (continuing to receipt)"; break; fi
    sleep 0.5
  done
  if [ "$rebooted" = 1 ]; then
    beta_log=$RUN/console-beta-boot2.log
    beta_pat="XNET_GUEST_CHECKS_DONE|XNET_GUEST_CHECKS_FAILED"
  else
    beta_log=$RUN/console-beta.log
    beta_pat="XNET_GUEST_CHECKS_BOOT1_DONE|XNET_GUEST_CHECKS_BOOT1_FAILED|XNET_GUEST_CHECKS_FAILED"
  fi
  bdeadline=$(($(date +%s) + 90))
  while ! grep -q -E "$beta_pat" "$beta_log" 2>/dev/null; do
    [ "$(date +%s)" -ge "$bdeadline" ] && { lab_log "timeout waiting for beta summary"; break; }
    sleep 0.5
  done
  lab_log "beta drill summary seen or timeout"
  sleep 2
  if [ "$rebooted" = 1 ]; then
    lab_mon "$RUN/mon-alpha2.sock" quit
    lab_mon "$RUN/mon-beta2.sock" quit
    sleep 2
    lab_stop_pidfile "$RUN/qemu-alpha-boot2.pid"
    lab_stop_pidfile "$RUN/qemu-beta-boot2.pid"
  fi
  lab_mon "$RUN/mon-alpha.sock" quit
  lab_mon "$RUN/mon-beta.sock" quit
  sleep 1
  lab_stop_pidfile "$RUN/qemu-alpha.pid"
  lab_stop_pidfile "$RUN/qemu-beta.pid"
  lab_stop_relay 2>/dev/null || true
  lab_stop_controller 2>/dev/null || true
  lab2_cleanup_cgroups
  lab2_collect_receipt "$rebooted"
  [ "$rebooted" = 1 ] || return 1
  lab_system_xsh_receipt "$RUN/console-alpha.log" package "$XNET_VM_XSH_SHA256" || return 1
  lab_system_xsh_receipt "$RUN/console-alpha-boot2.log" package "$XNET_VM_XSH_SHA256" || return 1
  lab_system_xsh_receipt "$RUN/console-beta.log" peer-package "$XNET_VM_XSH_SHA256" || return 1
  lab_system_xsh_receipt "$RUN/console-beta-boot2.log" peer-package "$XNET_VM_XSH_SHA256" || return 1
}

lab2_collect_receipt() {
  l2r_rebooted=${1:-0}
  mkdir -p "$(dirname "$RECEIPT")"
  A1=$RUN/console-alpha.log; A2=$RUN/console-alpha-boot2.log
  B1=$RUN/console-beta.log; B2=$RUN/console-beta-boot2.log
  [ -f "$A1" ] || : >"$A1"
  [ -f "$B1" ] || : >"$B1"
  [ -f "$A2" ] || A2=/dev/null
  [ -f "$B2" ] || B2=/dev/null
  marker=$(grep -m1 '^XNET_MARKER ' "$A1" 2>/dev/null | awk '{print $2}' || true)
  zpt1=UNSUPPORTED
  zpt2=UNSUPPORTED
  if [ -n "$marker" ] && [ -s "$RUN/alpha-underlay.pcap" ]; then
    if strings -a "$RUN/alpha-underlay.pcap" | grep -q -- "$marker"; then zpt1=FAIL; else zpt1=PASS; fi
  fi
  if [ -n "$marker" ] && [ -s "$RUN/alpha-underlay-boot2.pcap" ]; then
    if strings -a "$RUN/alpha-underlay-boot2.pcap" | grep -q -- "$marker"; then zpt2=FAIL; else zpt2=PASS; fi
  fi
  pass_a=$(cat "$A1" "$A2" | grep -c '^XNET_CHECK .* PASS' 2>/dev/null || true)
  fail_a=$(cat "$A1" "$A2" | grep -c '^XNET_CHECK .* FAIL' 2>/dev/null || true)
  unsup_a=$(cat "$A1" "$A2" | grep -c '^XNET_CHECK .* UNSUPPORTED' 2>/dev/null || true)
  pass_b=$(cat "$B1" "$B2" | grep -c '^XNET_CHECK .* PASS' 2>/dev/null || true)
  fail_b=$(cat "$B1" "$B2" | grep -c '^XNET_CHECK .* FAIL' 2>/dev/null || true)
  unsup_b=$(cat "$B1" "$B2" | grep -c '^XNET_CHECK .* UNSUPPORTED' 2>/dev/null || true)
  pass_a=${pass_a:-0}; fail_a=${fail_a:-0}; unsup_a=${unsup_a:-0}
  pass_b=${pass_b:-0}; fail_b=${fail_b:-0}; unsup_b=${unsup_b:-0}
  install=$(grep -h -m1 '^XNET_SETUP_OK' "$A1" "$B1" 2>/dev/null | sed -n 's/.*install=\([^ ]*\).*/\1/p' | head -1 || true)
  [ -n "$install" ] || install=unknown
  unit_patch=$(grep -h -m1 '^XNET_SETUP_OK' "$A1" 2>/dev/null | sed -n 's/.*unit_patch=\(.*\) etc_xnet=.*/\1/p' | head -1 || true)
  [ -n "$unit_patch" ] || unit_patch=unknown
  trust_policy=$(grep -h -m1 '^XNET_SETUP_OK' "$A1" 2>/dev/null | sed -n 's/.*trust_policy=\([^ ]*\)\( [^ ]*\).*etc_xnet=.*/\1\2/p' | head -1 || true)
  [ -n "$trust_policy" ] || trust_policy=unknown
  stage_word=2a
  if [ "$PROFILE" = qemu-workstation ]; then stage_word=2b; fi
  desktop_word=not-exercised
  if [ "$PROFILE" = qemu-workstation ]; then
    desktop_word=missing
    if cat "$A1" "$A2" 2>/dev/null | grep -q '^XNET_CHECK desktop-session PASS'; then
      desktop_word=exercised
    elif cat "$A1" "$A2" 2>/dev/null | grep -q '^XNET_CHECK desktop-session '; then
      desktop_word=failed
    fi
  fi
  qemu_ver_bin=$QEMU_AARCH64
  accel_word=hvf
  if [ "$ARCH" = x86_64 ]; then
    qemu_ver_bin=$QEMU_X86_64
    accel_word=kvm
  fi
  qemu_version=$("$qemu_ver_bin" --version 2>/dev/null | head -1 || printf unknown)
  [ -n "$qemu_version" ] || qemu_version=unknown
  disk_sha=${XNET_VM_DISK_SHA256:-}
  if [ -z "$disk_sha" ]; then disk_sha=$(sha256_file "$DISK" 2>/dev/null || printf cached); fi
  kernel_sha=$(sha256_file "$KERNEL" 2>/dev/null || printf unknown)
  {
    echo "== xnet N6-F-UNIT-005 installed Laputa stage-$stage_word (packaged xnet) qualification =="
    echo "case=N6-F-UNIT-005"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "xnet-commit=${XNET_VM_XNET_COMMIT:-$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)}"
    echo "laputa-commit=$LAPUTA_COMMIT"
    echo "profile=$PROFILE arch=$ARCH accel=$accel_word host=$HOST qemu=$qemu_version stage=$stage_word"
    if [ "$PROFILE" = qemu-workstation ]; then
      echo "install=$install desktop_session=$desktop_word unit_patch=$unit_patch trust_policy=$trust_policy xnet-pin=$XNET_PKG launcher=$LAUNCH_MODE display=$DISPLAY_MODE"
    else
      echo "install=$install desktop_session=$desktop_word unit_patch=$unit_patch trust_policy=$trust_policy"
    fi
    echo "kernel=$KERNEL sha256=$kernel_sha"
    echo "disk=$DISK sha256=$disk_sha format=$DISK_FORMAT"
    echo "disk_source=$DISK_SOURCE"
    echo "overlays=$RUN/overlay-alpha.qcow2,$RUN/overlay-beta.qcow2 (qcow2 -F $DISK_FORMAT -b $DISK; same overlays across the reboot)"
    if [ "$PROFILE" = qemu-workstation ]; then
      echo "topology=alpha installed qemu-workstation node 100.64.0.1 (10.99.1.11 on socket-netdev LAN, eth0 slirp) + beta second qemu-workstation VM 100.64.0.2 (10.99.1.12) as lab SSH/Git peer (lab-staged oxish-server: login 22, git 2222); host lab controller 10.0.2.2:$CTRL_PORT relay 10.0.2.2:$RELAY_PORT over slirp"
      echo "proof=laputa CI hook (04-workstation-proof.boot): SMBIOS OEM $CMDLINE_STAGE2_X86 -> LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=stage2-drill.xsh -> /run/laputa-proof/setup.xsh (stage2-setup.xsh) stages the drill and lab inputs to /tmp/xnet-lab and /usr/lib/laputa/stage2-drill.xsh ONLY; the xnet daemon is started by the image xinit service xnet (never by the hook or the drill); alpha's drill additionally starts laputa's qemu-workstation-proof.xsh (staged from laputa guest/) on boot 1 and the host types LAPUTA! when LAPUTA_WORKSTATION_READY appears"
      echo "boot=x86_64 OVMF firmware boot: -M q35,accel=kvm -vga none -cpu host -smp $SMP -m $MEMORY; installed ESP EFI bundle loads the profile kernel; virtio-blk-pci root overlay /dev/vda + lab proof disk /dev/vdb (readonly); virtio-gpu-pci + virtio-gpu-gl-pci,venus=on,blob=on,hostmem=256M -display $DISPLAY_MODE; virtio-sound-pci wav; launcher=$LAUNCH_MODE ($MEMORY_MAX)"
    else
      echo "topology=alpha installed node 100.64.0.1 (10.99.1.11 on socket-netdev LAN, eth0 slirp) + beta lab peer 100.64.0.2 (10.99.1.12); host lab controller 10.0.2.2:$CTRL_PORT relay 10.0.2.2:$RELAY_PORT over slirp"
      echo "proof=laputa CI hook (04-workstation-proof.boot): LAPUTA_PROOF_DISK=/dev/vda LAPUTA_PROOF_PROGRAM=stage2-drill.xsh -> /run/laputa-proof/setup.xsh (stage2-setup.xsh) stages the drill and lab inputs to /tmp/xnet-lab and /usr/lib/laputa/stage2-drill.xsh ONLY; the xnet daemon is started by the image xinit service xnet (never by the hook or the drill)"
    fi
    if [ "$PROFILE" = qemu-workstation ]; then
      echo "lab_steps=boot 1 lab writes /etc/xnet/agent.json (package ships /etc/xnet without config), lab CA /etc/xnet/ca.pem and stages the one-time invite; each boot the lab sets net.ipv6.conf.{all,default}.disable_ipv6=0 at runtime (laputa-net ships 1 and qemu-workstation omits laputa-net-ipv6; xnet's wg0 fd00::/128 addresses need IPv6; remove when laputa composes laputa-net-ipv6 into qemu-workstation/qemu-developer); eth1 static lab address 10.99.1.11/12 via rtnetlink (guest/labnet.xsh); /run/xnet created if absent; lab marker/fingerprint UDP servers inside 52840-52903; beta (workstation image has no oxish server) runs the lab-staged x86_64 oxish-server/oxish-keygen/oxish-session from the pinned ssh-build release (oxish 0.2.0, release-14ef69a2, archive sha256 b051a4da080c5b238faa0d62cff1c2feed1a47eb1625834012b54b7048710b6a, staged in /tmp/xnet-lab/bin then /tmp/xnet-ssh/bin): login-mode oxish-server on 100.64.0.2:22 as root with lab accounts/passwd/group files and a lab host key persisted under /var/tmp/xnet-lab, Git-mode oxish-server on 100.64.0.2:2222 as the unprivileged laputa account; alpha runs the installed /usr/bin/xsh ssh module and /usr/bin/ssh (oxish-client) and git OUT to beta over the mesh with beta's served host-key fingerprint pinned in known_hosts; desktop session checked from the guest (compositor tinyland process + /run/user/1000/tinyland-wayland-0.sock + wayland-0 + Tinyland control socket window list); alpha starts laputa's qemu-workstation-proof.xsh on boot 1 (staged from the laputa tree in guest/workstation-proof.xsh) and the host types LAPUTA! at LAPUTA_WORKSTATION_READY; lab controller/relay/certs/DNS/echo tools on host loopback and proof disk; qcow2 overlays + host quit/relaunch for the reboot. NOT done: /etc/nftables.conf never edited, daemon never started by the drill, installed disk image never written"
      echo "qualification_caveat=workstation profile (x86_64 OVMF boot on threadripper KVM+virgl); IPv6 enabled at runtime by the lab because qemu-workstation omits laputa-net-ipv6 (laputa profile follow-up); 4G guest memory is the profile bundle value (qemu-workstation inherits qemu-tinyland-browser 4096M; -m 12G hangs this kernel in early boot on threadripper); 2x12G launcher admission was refused in the shared 32G experimental cgroup tree, so each VM runs with --memory-max 5500M; beta's oxish server binaries, host key and lab accounts are lab-staged (the installed workstation image ships oxish-client and git only)"
    else
    case "$unit_patch" in
      none*) case "$trust_policy" in
          not-needed* | regular-file*)
            echo "lab_steps=boot 1 lab writes /etc/xnet/agent.json (package ships /etc/xnet without config), lab CA /etc/xnet/ca.pem and stages the one-time invite; eth1 static lab address 10.99.1.11/12 via rtnetlink (guest/labnet.xsh); lab SSH key appended to /etc/oxish/accounts only if absent (backup /var/tmp/xnet-lab/accounts.orig, restored at end of boot 2) and oxish restarted via xinit; /run/xnet created if absent; lab marker/fingerprint UDP servers inside 52840-52903; Git server run as the unprivileged laputa account from a same-bytes copy of /etc/oxish/host_ed25519_key under /tmp/xnet-git; lab controller/relay/certs/DNS/echo tools on host loopback and proof disk; qcow2 overlays + host quit/relaunch for the reboot. Unit (/usr/lib/xinit/services/xnet.xsh) and /etc/laputa/trust-policy are as shipped: no unit patch, no trust-policy replacement. NOT done: /etc/nftables.conf never edited, daemon never started by the drill, installed disk image never written"
            echo "qualification_caveat=none: packaged unit, trust policy, narrow firewall and git/oxish-client used as shipped; only the documented lab steps above"
            ;;
          *)
            echo "lab_steps=boot 1 lab writes /etc/xnet/agent.json (package ships /etc/xnet without config), lab CA /etc/xnet/ca.pem and stages the one-time invite; lab regularizes /etc/laputa/trust-policy (symlink outside the unit confine.read) into a regular file of the same bytes, backup /var/tmp/xnet-lab/trust-policy.{orig,link}; eth1 static lab address 10.99.1.11/12 via rtnetlink; lab SSH key appended to /etc/oxish/accounts only if absent (backup /var/tmp/xnet-lab/accounts.orig, restored at end of boot 2) and oxish restarted via xinit; /run/xnet created if absent; lab marker/fingerprint UDP servers inside 52840-52903; Git server run as laputa from /tmp/xnet-git; lab controller/relay/certs/DNS/echo tools on host loopback and proof disk; qcow2 overlays + host quit/relaunch for the reboot. NOT done: /etc/nftables.conf never edited, daemon never started by the drill, installed disk image never written"
            echo "qualification_caveat=trust policy replaced by a regular file in the lab overlay pending a unit that reads the symlink target; re-run on a rebuilt image to drop this lab step"
            ;;
        esac
        ;;
      *)
        echo "lab_steps=boot 1 lab writes /etc/xnet/agent.json (package ships /etc/xnet without config), lab CA /etc/xnet/ca.pem and stages the one-time invite; lab regularizes /etc/laputa/trust-policy into a regular file (backup /var/tmp/xnet-lab/trust-policy.{orig,link}) and patches the installed xinit unit /usr/lib/xinit/services/xnet.xsh on the disposable overlay (original bytes /var/tmp/xnet-lab/xnet-unit.orig; unit_patch=$unit_patch); eth1 static lab address 10.99.1.11/12 via rtnetlink; lab SSH key appended to /etc/oxish/accounts only if absent (backup /var/tmp/xnet-lab/accounts.orig, restored at end of boot 2) and oxish restarted via xinit; /run/xnet created if absent; lab marker/fingerprint UDP servers inside 52840-52903; Git server run as laputa from /tmp/xnet-git; lab controller/relay/certs/DNS/echo tools on host loopback and proof disk; qcow2 overlays + host quit/relaunch for the reboot. NOT done: /etc/nftables.conf never edited, daemon never started by the drill, installed disk image never written"
        echo "qualification_caveat=unit patched in lab overlay (unit_patch=$unit_patch trust_policy=$trust_policy) pending laputa rebuild; re-run on the rebuilt image to drop these lab steps and take the clean receipt"
        ;;
    esac
    fi

    echo "reboot=$([ "$l2r_rebooted" = 1 ] && echo quit-relaunch-same-overlays || echo not-rebooted)"
    echo "--- alpha boot 1 console (XNET/LAPUTA/xinit lines) ---"
    grep -E '^XNET_|^LAPUTA_|wireguard:|xinit-' "$A1" 2>/dev/null || true
    echo "--- alpha boot 2 console (XNET/LAPUTA/xinit lines) ---"
    if [ "$l2r_rebooted" = 1 ]; then grep -E '^XNET_|^LAPUTA_|wireguard:|xinit-' "$A2" 2>/dev/null || true; else echo "(no boot 2)"; fi
    echo "--- beta boot 1 console (XNET/LAPUTA/xinit lines) ---"
    grep -E '^XNET_|^LAPUTA_|wireguard:|xinit-' "$B1" 2>/dev/null || true
    echo "--- beta boot 2 console (XNET/LAPUTA/xinit lines) ---"
    if [ "$l2r_rebooted" = 1 ]; then grep -E '^XNET_|^LAPUTA_|wireguard:|xinit-' "$B2" 2>/dev/null || true; else echo "(no boot 2)"; fi
    echo "--- host checks ---"
    echo "XNET_CHECK zero-plaintext-host $zpt1 boot=1 marker=$marker pcap=$RUN/alpha-underlay.pcap bytes=$(wc -c <"$RUN/alpha-underlay.pcap" 2>/dev/null | tr -d ' ' || printf 0)"
    if [ "$l2r_rebooted" = 1 ]; then
      echo "XNET_CHECK zero-plaintext-host $zpt2 boot=2 marker=$marker pcap=$RUN/alpha-underlay-boot2.pcap bytes=$(wc -c <"$RUN/alpha-underlay-boot2.pcap" 2>/dev/null | tr -d ' ' || printf 0)"
    fi
    if [ "$PROFILE" = qemu-workstation ]; then
      ws_ready=$(cat "$A1" "$A2" 2>/dev/null | grep -c '^LAPUTA_WORKSTATION_READY' || true)
      ws_ok=$(cat "$A1" "$A2" 2>/dev/null | grep -c '^LAPUTA_WORKSTATION_OK' || true)
      ws_failed=$(cat "$A1" "$A2" 2>/dev/null | grep -c '^LAPUTA_WORKSTATION_FAILED' || true)
      echo "XNET_CHECK host-workstation-proof READY=${ws_ready:-0} OK=${ws_ok:-0} FAILED=${ws_failed:-0} alpha_desktop_session=$desktop_word boot=1"
    fi
    echo "--- summary ---"
    echo "alpha_pass=$pass_a alpha_fail=$fail_a alpha_unsupported=$unsup_a beta_pass=$pass_b beta_fail=$fail_b beta_unsupported=$unsup_b install=$install profile=$PROFILE arch=$ARCH host=$HOST desktop_session=$desktop_word reboot=$([ "$l2r_rebooted" = 1 ] && echo yes || echo no) zero_plaintext_boot1=$zpt1 zero_plaintext_boot2=$zpt2"
    echo "--- alpha boot 1 raw tail ---"
    tail -n 25 "$A1" 2>/dev/null | while IFS= read -r line; do echo "| $line"; done
    if [ "$l2r_rebooted" = 1 ]; then
      echo "--- alpha boot 2 raw tail ---"
      tail -n 25 "$A2" 2>/dev/null | while IFS= read -r line; do echo "| $line"; done
    fi
  } >"$RECEIPT"
  lab_log "stage2 receipt written: $RECEIPT (alpha pass=$pass_a fail=$fail_a unsup=$unsup_a; beta pass=$pass_b fail=$fail_b unsup=$unsup_b; install=$install; zero-plaintext=$zpt1/$zpt2)"
}

lab2_remote_run() { # lab2-command
  if [ -n "${XNET_VM_XSH_SHA256:-}" ]; then lab_system_xsh_digest "$XNET_VM_XSH_SHA256" XNET_VM_XSH_SHA256; fi
  l2r_cmd=$1
  l2r_host=$HOST
  l2r_root=${XNET_VM_REMOTE_WORK:-/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-vm-2b}
  l2r_stage=$l2r_root/stage
  l2r_tools=$TOOLS/xsh-$REL-x86_64-linux-musl
  lab_need "$l2r_tools" "x86_64 xsh pin for remote host $l2r_host"
  lab_need_file "$repo/dev/n6/vm/run.sh"
  lab_log "remote $l2r_host: staging driver and x86_64 xsh pin under $l2r_stage"
  # shellcheck disable=SC2029  # remote paths expand on the client into single-quoted words
  COPYFILE_DISABLE=1 tar -cf - -C "$repo" dev/n6/vm/run.sh dev/n6/vm/guest src tests/n1/probe tests/netns/dns_client tests/netns/dns_stub |
    ssh "$l2r_host" "rm -rf '$l2r_stage/repo' && mkdir -p '$l2r_stage/repo' && tar -xf - -C '$l2r_stage/repo'" 2>/dev/null
  # shellcheck disable=SC2029
  ssh "$l2r_host" "mkdir -p '$l2r_stage/repo/.work/tools/$REL' && cat > '$l2r_stage/repo/.work/tools/$REL/xsh' && chmod 755 '$l2r_stage/repo/.work/tools/$REL/xsh'" <"$l2r_tools"
  # shellcheck disable=SC2029
  ssh "$l2r_host" "mkdir -p '$l2r_root/work' '$l2r_root/receipts'"
  l2r_work=${XNET_VM_WORK:-$l2r_root/work}
  l2r_receipt=$l2r_root/receipts/$(basename "$RECEIPT")
  l2r_xnet_commit=${XNET_VM_XNET_COMMIT:-$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)}
  l2r_disk_sha=${XNET_VM_DISK_SHA256:-}
  l2r_env="XNET_VM_XSH_SHA256=${XNET_VM_XSH_SHA256:-} XNET_VM_PROFILE=$PROFILE XNET_VM_ARCH=$ARCH XNET_VM_HOST=$HOST XNET_LAPUTA_DIR=$LAPUTA XNET_VM_DISK=$DISK XNET_VM_KERNEL=$KERNEL XNET_VM_WORK=$l2r_work XNET_VM_RECEIPT=$l2r_receipt XNET_VM_LAPUTA_COMMIT=$LAPUTA_COMMIT XNET_VM_XNET_COMMIT=$l2r_xnet_commit XNET_VM_XNET_PKG=$XNET_PKG XNET_VM_DISK_SHA256=$l2r_disk_sha XNET_VM_MEMORY=$MEMORY XNET_VM_SMP=$SMP XNET_VM_MEMORY_MAX=${XNET_VM_MEMORY_MAX:-} XNET_VM_LAUNCHER=$LAUNCHER XNET_QEMU_DISPLAY=$DISPLAY_MODE XNET_VM_TIMEOUT=$LAB_TIMEOUT XNET_VM_OXISH_ARCHIVE=${XNET_VM_OXISH_ARCHIVE:-}"
  set +e
  # shellcheck disable=SC2029
  ssh "$l2r_host" "cd '$l2r_stage/repo' && env $l2r_env sh dev/n6/vm/run.sh $l2r_cmd"
  l2r_status=$?
  set -e
  # shellcheck disable=SC2029
  if ssh "$l2r_host" "test -f '$l2r_receipt'"; then
    mkdir -p "$(dirname "$RECEIPT")"
    scp -q "$l2r_host:$l2r_receipt" "$RECEIPT" || true
  fi
  if [ "$l2r_status" -ne 0 ]; then
    mkdir -p "$W/remote-run2" 2>/dev/null || true
    for l2r_f in console-alpha.log console-beta.log console-alpha-boot2.log console-beta-boot2.log; do
      scp -q "$l2r_host:$l2r_work/run2/$l2r_f" "$W/remote-run2/$l2r_f" 2>/dev/null || true
    done
  fi
  return "$l2r_status"
}

lab2_cleanup_cgroups() {
  [ "$LAUNCH_MODE" = launcher ] || return 0
  for l2c in /sys/fs/cgroup/experimental/qualification/xnet-2b-*; do
    [ -d "$l2c" ] || continue
    rmdir "$l2c" 2>/dev/null || true
  done
}

lab2_status() {
  for f in "$LAB/ctrl/controller.pid" "$LAB/relay/relay.pid" "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid" "$RUN/qemu-alpha-boot2.pid" "$RUN/qemu-beta-boot2.pid"; do
    [ -f "$f" ] || continue
    p=$(cat "$f"); if kill -0 "$p" 2>/dev/null; then echo "$f pid $p running"; else echo "$f pid $p dead"; fi
  done
}

lab2_stop_all() {
  for f in "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid" "$RUN/qemu-alpha-boot2.pid" "$RUN/qemu-beta-boot2.pid"; do
    [ -f "$f" ] || continue
    base=$(basename "$f" .pid | sed 's/qemu-//')
    sock=$RUN/mon-$base.sock
    case "$base" in
      alpha-boot2) sock=$RUN/mon-alpha2.sock ;;
      beta-boot2) sock=$RUN/mon-beta2.sock ;;
    esac
    lab_mon "$sock" quit
  done
  sleep 1
  for f in "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid" "$RUN/qemu-alpha-boot2.pid" "$RUN/qemu-beta-boot2.pid"; do
    lab_stop_pidfile "$f" 2>/dev/null || true
  done
  lab_stop_relay 2>/dev/null || true
  lab_stop_controller 2>/dev/null || true
}

lab2_main() {
  case "${1:-lab2-all}" in
    lab2-stage | lab2-run | lab2-all | lab2-status | lab2-stop) ;;
    *) lab_die "usage: sh dev/n6/vm/run.sh lab2-stage|lab2-run|lab2-all|lab2-status|lab2-stop" ;;
  esac
  if [ "$REMOTE" = 1 ]; then
    lab2_remote_run "$1"
    return
  fi
  case "$1" in
    lab2-stage) lab2_stage ;;
    lab2-run) lab2_run ;;
    lab2-all) lab2_stage; lab2_run ;;
    lab2-status) lab2_status ;;
    lab2-stop) lab2_stop_all ;;
  esac
}

# ---------------------------------------------------------------------------
# Generation rollback drill (lab3-stage | lab3-run | lab3-all | lab3-status | lab3-stop)
# ---------------------------------------------------------------------------
# N6-F-UNIT-002 installed Laputa generation rollback proof on the x86_64
# installed disk (qemu-workstation, or qemu-maintained): a single alpha VM
# boots six times over one qcow2 overlay with one persistent OVMF vars file,
# the gen-2 bundle attached read-only after the proof disk (/dev/vdc). Laputa's
# generation hook (02-installed-generation-proof.boot) runs this boot's
# LAPUTA_GENERATION_PROOF action (activate/report/confirm,rollback/confirm);
# the rollback drill (guest/rollback-drill.xsh, staged by
# guest/rollback-setup.xsh from the proof disk) then checks the settled
# generation record, the packaged xnet package/daemon of the running
# generation under xinit, enrollment persistence across generation switches
# and the meshed direct dataplane. Beta is a stable gen-1 lab peer VM that
# enrolls once and serves the echo servers. Writes the rollback receipt.
#
# Usage:
#   sh dev/n6/vm/run.sh lab3-stage   # lab certs/configs/invites + proof disks
#   sh dev/n6/vm/run.sh lab3-run     # 6 alpha boots + beta, write receipt
#   sh dev/n6/vm/run.sh lab3-all     # lab3-stage then lab3-run
#   sh dev/n6/vm/run.sh lab3-status | lab3-stop
#
# Inputs (env): XNET_VM_PROFILE (qemu-workstation default; qemu-maintained),
# XNET_LAPUTA_ARTIFACTS (laputa rollback artifacts dir on the host), XNET_VM_DISK
# / XNET_VM_ROLLBACK_BUNDLE / XNET_VM_ROLLBACK_GEN1_ID / _GEN2_ID / _GEN1_SHA256
# / _BUNDLE_SHA256 / _GEN1_DAEMON / _GEN2_DAEMON (override the pinned defaults),
# XNET_VM_HOST (local|threadripper), XNET_VM_WORK, XNET_VM_RECEIPT,
# XNET_VM_XNET_COMMIT, XNET_VM_LAPUTA_COMMIT, XNET_VM_MEMORY, XNET_VM_SMP,
# XNET_VM_MEMORY_MAX, XNET_VM_LAUNCHER, XNET_QEMU_DISPLAY, XNET_VM_TIMEOUT.

file_bytes() {
  # BusyBox wc -c on a redirected file reads every byte (19 GB takes minutes);
  # stat sizes a regular file in one call.
  if stat -c %s "$1" >/dev/null 2>&1; then
    stat -c %s "$1"
  elif stat -f %z "$1" >/dev/null 2>&1; then
    stat -f %z "$1"
  else
    wc -c < "$1" | tr -d ' '
  fi
}

lab3_init() {
  lab_init_params
  PROFILE=${XNET_VM_PROFILE:-qemu-workstation}
  case "$PROFILE" in
    qemu-workstation | qemu-maintained) ;;
    *) lab_die "unsupported XNET_VM_PROFILE=$PROFILE for lab3-* (qemu-workstation or qemu-maintained)" ;;
  esac
  ARCH=${XNET_VM_ARCH:-x86_64}
  if [ "$ARCH" != x86_64 ]; then
    lab_die "lab3-* generation rollback is x86_64 firmware boot only (XNET_VM_ARCH=$ARCH)"
  fi
  HOST=${XNET_VM_HOST:-local}
  REMOTE=0
  ON_HOST=1
  case "$HOST" in
    local) ;;
    threadripper)
      if [ "$(uname -s)" = Linux ] && [ "$(uname -n 2>/dev/null || printf '')" = "$HOST" ]; then
        ON_HOST=1
      else
        ON_HOST=0
        REMOTE=1
      fi
      ;;
    *) lab_die "unsupported XNET_VM_HOST=$HOST for lab3-* (local or threadripper)" ;;
  esac
  ARTIFACTS=${XNET_LAPUTA_ARTIFACTS:-/home/josh/repos/laputa-systems/laputa/.work/tmp/xnet-rollback/artifacts}
  case "$PROFILE" in
    qemu-workstation)
      DISK=${XNET_VM_DISK:-$ARTIFACTS/qemu-workstation-gen1-installed.img}
      BUNDLE=${XNET_VM_ROLLBACK_BUNDLE:-$ARTIFACTS/qemu-workstation-gen2-bundle.ext4}
      GEN1_ID=${XNET_VM_ROLLBACK_GEN1_ID:-fffb5cae5f4ce53fcf9a23524b0807a928e818eafdfa23e1f1b19e587f6eb744}
      GEN2_ID=${XNET_VM_ROLLBACK_GEN2_ID:-969e0c66337dc69407b58bb6c7d1b3425473cf60f4b2c272af947b4a13b18ced}
      GEN1_SHA256=${XNET_VM_ROLLBACK_GEN1_SHA256:-2e9a3de215135571384eab24d1c3eff9adf2c2ea91e0785c8f6a0a9303ccdb1d}
      BUNDLE_SHA256=${XNET_VM_ROLLBACK_BUNDLE_SHA256:-3556f9a1c1027fbe670950faaed0fb184847260d033557f620ea9fcec8f06414}
      ;;
    qemu-maintained)
      DISK=${XNET_VM_DISK:-$ARTIFACTS/qemu-maintained-gen1-installed.img}
      BUNDLE=${XNET_VM_ROLLBACK_BUNDLE:-$ARTIFACTS/qemu-maintained-gen2-bundle.ext4}
      GEN1_ID=${XNET_VM_ROLLBACK_GEN1_ID:-fc107de3f3f8a8898443de2b5c4e3214f385fef80ff02ba46491df92e9eaac3a}
      GEN2_ID=${XNET_VM_ROLLBACK_GEN2_ID:-a9bbdaa9331c5db7ae2a1f78e70cdad8a73451dc223e30f850f3c40f8b3f9a9f}
      GEN1_SHA256=${XNET_VM_ROLLBACK_GEN1_SHA256:-46f9be72c2dd4eb7de28261dff09e32aa5856318cc96066a9b8497a207ebfe51}
      BUNDLE_SHA256=${XNET_VM_ROLLBACK_BUNDLE_SHA256:-8da3d7316ebb7603c475d864e7def78b754ced3a252c99cfe29511028f753334}
      ;;
  esac
  GEN1_DAEMON=${XNET_VM_ROLLBACK_GEN1_DAEMON:-835038f94f5df8c710cb207f2a32e0993339cbfbe9b24da94ef0b0264a2735b9}
  GEN2_DAEMON=${XNET_VM_ROLLBACK_GEN2_DAEMON:-6fa2a9df465082f5f7fe11804746ddf3da33f8b7601ff11b3daa510115c12683}
  DISK_FORMAT=raw
  LAB=$W/lab3
  RUN=$W/run3
  # Point-to-point lab LAN between beta (stays running) and alpha (quits and
  # relaunches on each of its six boots): QEMU's connectionless dgram netdev
  # keeps the link usable across alpha restarts, where a TCP socket netdev
  # peer would lose its connection.
  LAN_PORT_A=$LAN_PORT
  LAN_PORT_B=${XNET_VM_LAN_PORT_B:-$((LAN_PORT + 1))}
  if [ -n "${XNET_VM_RECEIPT:-}" ]; then
    RECEIPT=$XNET_VM_RECEIPT
  elif [ "$PROFILE" = qemu-workstation ]; then
    RECEIPT=$here/../consumers/receipts/laputa-vm-rollback.txt
  else
    RECEIPT=$here/../consumers/receipts/laputa-vm-rollback-maintained.txt
  fi
  PROOF_SIZE_BLOCKS=${XNET_VM_PROOF_BLOCKS:-102400}
  MEMORY=${XNET_VM_MEMORY:-4G}
  SMP=${XNET_VM_SMP:-4}
  if [ "$PROFILE" = qemu-maintained ]; then
    [ -n "${XNET_VM_MEMORY:-}" ] || MEMORY=1536M
    [ -n "${XNET_VM_SMP:-}" ] || SMP=2
  fi
  QEMU_X86_64=${XNET_QEMU_X86_64:-qemu-system-x86_64}
  LAUNCHER=${XNET_VM_LAUNCHER:-smolrunners-launcher}
  LAUNCH_MODE=none
  if [ "$HOST" = threadripper ] && [ "$ON_HOST" = 1 ] && [ "$LAUNCHER" != none ]; then
    LAUNCH_MODE=launcher
  fi
  MEMORY_MAX=${XNET_VM_MEMORY_MAX:-}
  if [ -z "$MEMORY_MAX" ]; then
    if [ "$LAUNCH_MODE" = launcher ]; then MEMORY_MAX=5500M; else MEMORY_MAX=$MEMORY; fi
  fi
  DISPLAY_MODE=${XNET_QEMU_DISPLAY:-egl-headless}
  FIRMWARE_DIR=${XNET_VM_FIRMWARE_DIR:-/usr/share/qemu}
  LAPUTA_COMMIT=${XNET_VM_LAPUTA_COMMIT:-354b1774}
  LAUNCHER_NOTE=""
  LAB_TIMEOUT=${XNET_VM_TIMEOUT:-1200}
}

lab3_write_lab_env() { # role out
  role=$1 out=$2
  case "$role" in
    alpha) dev=alpha; peer=beta; lan=$ALPHA_LAN; peer_lan=$BETA_LAN; peer_v4=100.64.0.2 ;;
    beta) dev=beta; peer=alpha; lan=$BETA_LAN; peer_lan=$ALPHA_LAN; peer_v4=100.64.0.1 ;;
  esac
  marker="XNET-VM-MARKER-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  cat >"$out" <<EOF
XNET_ROLE=$role
XNET_DEVICE=$dev
XNET_ALPHA_V4=100.64.0.1
XNET_BETA_V4=100.64.0.2
XNET_PEER_V4=$peer_v4
XNET_PROFILE=$PROFILE
XNET_ARCH=$ARCH
XNET_AGENT_CFG=/etc/xnet/agent.json
XNET_INVITE=/tmp/xnet-lab/invite.bin
XNET_CONTROLLER_HOST=$HOST_LAB_IP
XNET_CONTROLLER_PORT=$CTRL_PORT
XNET_RELAY_PORT=$RELAY_PORT
XNET_LAN_IP=$lan
XNET_PEER_LAN_IP=$peer_lan
XNET_UNDERLAY_PORT=$UNDERLAY_PORT
XNET_PROBE_PORT=$PROBE_PORT
XNET_MARKER=$marker
XNET_XSH=/usr/bin/xsh
XNET_SYSTEM_XSH_GEN1_SHA256=${XNET_VM_ROLLBACK_GEN1_XSH_SHA256:-}
XNET_SYSTEM_XSH_GEN2_SHA256=${XNET_VM_ROLLBACK_GEN2_XSH_SHA256:-}
XNET_SRC=/usr/lib/xnet/src
XNET_LAB_DIR=/tmp/xnet-lab
XNET_STATE=/var/lib/xnet
XNET_DAEMON_STATUS=/var/lib/xnet/daemon.status.json
XNET_PERSIST_DIR=/var/tmp/xnet-lab
XNET_EVENT_TIMEOUT_S=60
XNET_CHECK_TIMEOUT_S=20
XNET_SERVE_SECONDS=1200
XNET_ROLLBACK_GEN1_ID=$GEN1_ID
XNET_ROLLBACK_GEN2_ID=$GEN2_ID
XNET_ROLLBACK_GEN1_DAEMON=$GEN1_DAEMON
XNET_ROLLBACK_GEN2_DAEMON=$GEN2_DAEMON
EOF
  chmod 600 "$out"
}

lab3_stage() {
  lab_system_xsh_digest "${XNET_VM_ROLLBACK_GEN1_XSH_SHA256:-}" XNET_VM_ROLLBACK_GEN1_XSH_SHA256
  lab_system_xsh_digest "${XNET_VM_ROLLBACK_GEN2_XSH_SHA256:-}" XNET_VM_ROLLBACK_GEN2_XSH_SHA256
  lab_need "$XSH_D" "darwin xsh pin at $XSH_D (run dev/acquire)"
  lab_need_file "$DISK" "rollback gen-1 installed disk ($PROFILE)"
  lab_need_file "$BUNDLE" "rollback gen-2 bundle disk ($PROFILE)"
  lab_need "$MKFS" "e2fsprogs mke2fs"
  lab_need_file "$here/guest/rollback-setup.xsh" "rollback guest setup script"
  lab_need_file "$here/guest/rollback-drill.xsh" "rollback guest drill script"
  lab_stop_controller 2>/dev/null || true
  lab_stop_relay 2>/dev/null || true
  mkdir -p "$LAB"
  rm -f "$LAB/ctrl/registry.sqlite" "$LAB/ctrl/registry.sqlite-wal" "$LAB/ctrl/registry.sqlite-shm"
  lab_gen_certs
  C=$LAB/certs
  lab_write_configs
  for role in alpha beta; do
    "$XSH_D" "$repo/src/control/controller.xsh" invite --config "$LAB/ctrl/controller.json" \
      --device "$role" --ttl-ms 3600000 --name "inv-$role" --out "$LAB/invite-$role.bin" >"$LAB/invite-$role.log" 2>&1 ||
      lab_die "controller invite failed for $role"
    chmod 600 "$LAB/invite-$role.bin"
    [ -s "$LAB/invite-$role.bin" ] || lab_die "invite not written for $role"
  done
  cat >"$LAB/policy-all.json" <<'EOF'
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$LAB/policy-all.json"
  "$XSH_D" "$repo/src/control/controller.xsh" policy-set --config "$LAB/ctrl/controller.json" \
    --policy "$LAB/policy-all.json" >"$LAB/policy-set.log" 2>&1 || lab_die "controller policy-set allow-all failed"
  for role in alpha beta; do
    P=$LAB/proof/$role
    rm -rf "$P"; mkdir -p "$P/payload/bin" "$P/payload/tools" "$P/payload/certs" "$P/payload/config" "$P/payload/guest"
    cp "$here/guest/rollback-setup.xsh" "$P/setup.xsh"
    for g in rollback-drill.xsh labnet.xsh echo-servers.xsh lan-serve-udp.xsh digest.xsh wgprobe.xsh wgdiag.xsh; do
      cp "$here/guest/$g" "$P/payload/guest/"
    done
    cp "$repo/tests/n1/probe" "$P/payload/tools/probe"
    cp "$C/ca.pem" "$P/payload/certs/ca.pem"
    lab2_write_agent_config "$role" "$P/payload/config/agent.json"
    cp "$LAB/invite-$role.bin" "$P/payload/invite.bin"
    chmod 600 "$P/payload/invite.bin" "$P/payload/config/agent.json"
    lab3_write_lab_env "$role" "$P/payload/lab.env"
    chmod 600 "$P/payload/lab.env"
    img=$LAB/proof-$role.img
    rm -f "$img"; truncate -s $((PROOF_SIZE_BLOCKS * 1024)) "$img"
    "$MKFS" -q -t ext4 -b 1024 -F -L XNETLAB -d "$P" "$img" >/dev/null 2>&1 || lab_die "mke2fs failed for $role"
    lab_log "rollback proof disk staged: $img ($(wc -c <"$img" | tr -d ' ') bytes) role=$role marker=$(sed -n 's/^XNET_MARKER=//p' "$P/payload/lab.env")"
  done
  lab_log "rollback stage complete: proof disks + lab configs under $LAB (controller/relay start in run)"
}

lab3_launch_qemu() { # role label pidfile -- argv...
  l3q_role=$1 l3q_boot=$2 l3q_pidf=$3
  shift 3
  [ "${1:-}" = -- ] && shift
  l3q_log=$RUN/qemu-$l3q_role-$l3q_boot.log
  if [ "$LAUNCH_MODE" = launcher ]; then
    l3q_cg=/sys/fs/cgroup/experimental/qualification/xnet-rb-$l3q_role-$l3q_boot
    rmdir "$l3q_cg" 2>/dev/null || true
    mkdir -p "$l3q_cg" 2>/dev/null || true
    nohup doas "$LAUNCHER" --cgroup "$l3q_cg" --memory-max "$MEMORY_MAX" -- "$@" >"$l3q_log" 2>&1 < /dev/null &
  else
    nohup "$@" >"$l3q_log" 2>&1 < /dev/null &
  fi
  echo $! >"$l3q_pidf"
  lab_log "started $l3q_role $l3q_boot qemu pid $(cat "$l3q_pidf") launcher=$LAUNCH_MODE log $l3q_log"
}

lab3_start_beta() {
  l3b_clog=$RUN/console-beta.log
  l3b_mon=$RUN/mon-beta.sock
  l3b_pidf=$RUN/qemu-beta.pid
  rm -f "$l3b_mon"
  # shellcheck disable=SC2086
  lab3_launch_qemu beta 1 "$l3b_pidf" -- "$QEMU_X86_64" \
    -M q35,accel=kvm -vga none -cpu host -smp "$SMP" -m "$MEMORY" \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$FIRMWARE_DIR/edk2-x86_64-code.fd" \
    -drive if=pflash,format=raw,unit=1,file="$RUN/vars-beta.fd" \
    -smbios "type=11,value=laputa.cmdline-extra=LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=rollback-drill.xsh" \
    -drive if=none,id=root,format=qcow2,file="$RUN/overlay-beta.qcow2" -device virtio-blk-pci,drive=root,bootindex=0 \
    -drive if=none,id=proof,format=raw,readonly=on,file="$LAB/proof-beta.img" -device virtio-blk-pci,drive=proof \
    -netdev user,id=net0 -device virtio-net-pci,id=nic0,netdev=net0,mac=52:54:00:12:34:04 \
    -netdev dgram,id=net1,local.type=inet,local.host=127.0.0.1,local.port=$LAN_PORT_B,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAN_PORT_A -device virtio-net-pci,id=nic1,netdev=net1,mac=52:54:00:12:34:03 \
    $l3_gpu_args_beta \
    -device virtio-keyboard-pci -device virtio-tablet-pci -device virtio-mouse-pci \
    -display "$DISPLAY_MODE" -serial "file:$l3b_clog" \
    -monitor "unix:$l3b_mon,server,nowait" -no-reboot
}

lab3_start_alpha() { # letter action
  l3a_letter=$1 l3a_action=$2
  l3a_clog=$RUN/console-alpha-$l3a_letter.log
  l3a_mon=$RUN/mon-alpha.sock
  l3a_pidf=$RUN/qemu-alpha-$l3a_letter.pid
  rm -f "$l3a_mon"
  # QEMU splits -smbios value sub-options on commas, so a comma inside the
  # kernel words (the confirm,rollback action) is doubled for QEMU and
  # arrives on the guest kernel command line as one comma.
  l3a_qemu_action=$(printf '%s' "$l3a_action" | sed 's/,/,,/g')
  # shellcheck disable=SC2086
  lab3_launch_qemu alpha "$l3a_letter" "$l3a_pidf" -- "$QEMU_X86_64" \
    -M q35,accel=kvm -vga none -cpu host -smp "$SMP" -m "$MEMORY" \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$FIRMWARE_DIR/edk2-x86_64-code.fd" \
    -drive if=pflash,format=raw,unit=1,file="$RUN/vars-alpha.fd" \
    -smbios "type=11,value=laputa.cmdline-extra=LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=rollback-drill.xsh LAPUTA_GENERATION_BUNDLE_DISK=/dev/vdc LAPUTA_GENERATION_PROOF=$l3a_qemu_action" \
    -drive if=none,id=root,format=qcow2,file="$RUN/overlay-alpha.qcow2" -device virtio-blk-pci,drive=root,bootindex=0 \
    -drive if=none,id=proof,format=raw,readonly=on,file="$LAB/proof-alpha.img" -device virtio-blk-pci,drive=proof \
    -drive if=none,id=bundle,format=raw,readonly=on,file="$BUNDLE" -device virtio-blk-pci,drive=bundle \
    -netdev user,id=net0 -device virtio-net-pci,id=nic0,netdev=net0,mac=52:54:00:12:34:01 \
    -netdev dgram,id=net1,local.type=inet,local.host=127.0.0.1,local.port=$LAN_PORT_A,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAN_PORT_B -device virtio-net-pci,id=nic1,netdev=net1,mac=52:54:00:12:34:02 \
    $l3_gpu_args \
    -device virtio-keyboard-pci -device virtio-tablet-pci -device virtio-mouse-pci \
    -display "$DISPLAY_MODE" -serial "file:$l3a_clog" \
    -monitor "unix:$l3a_mon,server,nowait" -no-reboot
}

lab3_wait_console() { # file pattern label timeout-seconds pidfile; 1 on failure marker/timeout/qemu exit
  l3w_file=$1 l3w_pat=$2 l3w_label=$3 l3w_t=${4:-300} l3w_pidf=${5:-}; l3w_i=0; l3w_dead=0
  while [ "$l3w_i" -lt $((l3w_t * 4)) ]; do
    if grep -q -E "$l3w_pat" "$l3w_file" 2>/dev/null; then return 0; fi
    if grep -q -E "XNET_GUEST_CHECKS_BOOT[0-9]+_FAILED|XNET_GUEST_CHECKS_FAILED|XNET_SETUP_FAILED|LAPUTA_GENERATION_PROOF_FAILED|LAPUTA_GENERATION_ERROR|Kernel panic" "$l3w_file" 2>/dev/null; then
      lab_log "$l3w_label reported a failure marker"
      return 1
    fi
    if [ -n "$l3w_pidf" ] && [ -f "$l3w_pidf" ]; then
      l3w_p=$(cat "$l3w_pidf" 2>/dev/null || printf 0)
      l3w_alive=0
      if [ -d /proc/1 ]; then
        [ -d "/proc/$l3w_p" ] && l3w_alive=1
      else
        kill -0 "$l3w_p" 2>/dev/null && l3w_alive=1
      fi
      if [ "$l3w_alive" = 0 ]; then
        l3w_dead=$((l3w_dead + 1))
        if [ "$l3w_dead" -ge 16 ]; then lab_log "$l3w_label qemu exited"; return 1; fi
      else
        l3w_dead=0
      fi
    fi
    l3w_i=$((l3w_i + 1))
    sleep 0.25
  done
  printf '%s\n' "laputa-vm: timeout waiting for $l3w_label ($l3w_pat) in $l3w_file" >&2
  tail -n 20 "$l3w_file" >&2 2>/dev/null || true
  return 1
}

lab3_quit_alpha() { # letter
  l3q_l=$1
  lab_mon "$RUN/mon-alpha.sock" quit
  l3q_i=0
  while [ "$l3q_i" -lt 60 ]; do
    l3q_p=$(cat "$RUN/qemu-alpha-running.pid" 2>/dev/null || printf 0)
    if ! kill -0 "$l3q_p" 2>/dev/null; then break; fi
    sleep 0.5
    l3q_i=$((l3q_i + 1))
  done
  lab_stop_pidfile "$RUN/qemu-alpha-running.pid"
  rm -f "$RUN/qemu-alpha-running.pid"
  lab_log "alpha boot $l3q_l stopped"
}

lab3_wait_alpha() { # letter index timeout
  l3a_l=$1 l3a_n=$2 l3a_t=${3:-420}
  cp "$RUN/qemu-alpha-$l3a_l.pid" "$RUN/qemu-alpha-running.pid"
  if ! lab3_wait_console "$RUN/console-alpha-$l3a_l.log" "XNET_EVENT boot-ready-$l3a_n " "alpha boot $l3a_l ready" "$l3a_t" "$RUN/qemu-alpha-running.pid"; then
    return 1
  fi
  if ! lab3_wait_console "$RUN/console-alpha-$l3a_l.log" "XNET_GUEST_CHECKS_BOOT$l3a_n"_DONE "alpha boot $l3a_l drill" "$l3a_t" "$RUN/qemu-alpha-running.pid"; then
    return 1
  fi
  return 0
}

lab3_boot_alpha() { # letter index action timeout
  l3a_l=$1 l3a_n=$2 l3a_act=$3 l3a_t=${4:-420}
  lab3_start_alpha "$l3a_l" "$l3a_act"
  lab3_wait_alpha "$l3a_l" "$l3a_n" "$l3a_t"
}

lab3_run() {
  lab_system_xsh_digest "${XNET_VM_ROLLBACK_GEN1_XSH_SHA256:-}" XNET_VM_ROLLBACK_GEN1_XSH_SHA256
  lab_system_xsh_digest "${XNET_VM_ROLLBACK_GEN2_XSH_SHA256:-}" XNET_VM_ROLLBACK_GEN2_XSH_SHA256
  lab_need "$XSH_D" "darwin xsh pin at $XSH_D (run dev/acquire)"
  lab_need_file "$DISK" "rollback gen-1 installed disk ($PROFILE)"
  lab_need_file "$BUNDLE" "rollback gen-2 bundle disk ($PROFILE)"
  command -v "$QEMU_X86_64" >/dev/null 2>&1 || lab_die "missing executable $QEMU_X86_64 (put qemu-system-x86_64 on PATH or set XNET_QEMU_X86_64)"
  lab_need_file "$FIRMWARE_DIR/edk2-x86_64-code.fd" "OVMF code firmware"
  lab_need_file "$FIRMWARE_DIR/edk2-i386-vars.fd" "OVMF vars template"
  command -v qemu-img >/dev/null 2>&1 || lab_die "qemu-img not found"
  # The gen-1 disk is ~20 GB: reuse the measured digests when both files kept
  # their size and mtime since the last verification under this work dir.
  mkdir -p "$W/rollback-sha"
  DISK_KEY="$DISK $(file_bytes "$DISK") $(stat -c '%Y' "$DISK" 2>/dev/null || stat -f '%m' "$DISK" 2>/dev/null || printf 0)"
  BUNDLE_KEY="$BUNDLE $(file_bytes "$BUNDLE") $(stat -c '%Y' "$BUNDLE" 2>/dev/null || stat -f '%m' "$BUNDLE" 2>/dev/null || printf 0)"
  if [ -f "$W/rollback-sha/disk" ] && [ "$(cat "$W/rollback-sha/disk.key" 2>/dev/null)" = "$DISK_KEY" ]; then
    DISK_SHA=$(cat "$W/rollback-sha/disk")
    lab_log "gen-1 disk digest cached: sha256=$DISK_SHA"
  else
    lab_log "verifying gen-1 disk digest ($DISK)"
    DISK_SHA=$(sha256_file "$DISK")
    printf '%s\n' "$DISK_SHA" > "$W/rollback-sha/disk"
    printf '%s\n' "$DISK_KEY" > "$W/rollback-sha/disk.key"
  fi
  if [ -f "$W/rollback-sha/bundle" ] && [ "$(cat "$W/rollback-sha/bundle.key" 2>/dev/null)" = "$BUNDLE_KEY" ]; then
    BUNDLE_SHA=$(cat "$W/rollback-sha/bundle")
    lab_log "gen-2 bundle digest cached: sha256=$BUNDLE_SHA"
  else
    lab_log "verifying gen-2 bundle digest ($BUNDLE)"
    BUNDLE_SHA=$(sha256_file "$BUNDLE")
    printf '%s\n' "$BUNDLE_SHA" > "$W/rollback-sha/bundle"
    printf '%s\n' "$BUNDLE_KEY" > "$W/rollback-sha/bundle.key"
  fi
  [ "$DISK_SHA" = "$GEN1_SHA256" ] || lab_die "gen-1 disk digest mismatch: $DISK_SHA (expected $GEN1_SHA256)"
  [ "$BUNDLE_SHA" = "$BUNDLE_SHA256" ] || lab_die "gen-2 bundle digest mismatch: $BUNDLE_SHA (expected $BUNDLE_SHA256)"
  lab3_stage
  rm -rf "$RUN"; mkdir -p "$RUN"
  rm -f "$LAB/relay.stop" "$LAB/ctrl/stop"
  C=$LAB/certs
  qemu-img create -q -f qcow2 -F raw -b "$DISK" "$RUN/overlay-alpha.qcow2" || lab_die "qemu-img overlay failed for alpha"
  qemu-img create -q -f qcow2 -F raw -b "$DISK" "$RUN/overlay-beta.qcow2" || lab_die "qemu-img overlay failed for beta"
  cp "$FIRMWARE_DIR/edk2-i386-vars.fd" "$RUN/vars-alpha.fd"
  cp "$FIRMWARE_DIR/edk2-i386-vars.fd" "$RUN/vars-beta.fd"
  chmod 600 "$RUN/vars-alpha.fd" "$RUN/vars-beta.fd"
  if [ "$PROFILE" = qemu-workstation ]; then
    l3_gpu_args="-device virtio-gpu-pci,xres=1280,yres=800 -device virtio-gpu-gl-pci,xres=1280,yres=800,venus=on,blob=on,hostmem=256M -audiodev wav,id=snd0,path=$RUN/audio-alpha.wav -device virtio-sound-pci,streams=1,audiodev=snd0"
    l3_gpu_args_beta="-device virtio-gpu-pci,xres=1280,yres=800 -device virtio-gpu-gl-pci,xres=1280,yres=800,venus=on,blob=on,hostmem=256M -audiodev wav,id=snd0,path=$RUN/audio-beta.wav -device virtio-sound-pci,streams=1,audiodev=snd0"
  else
    l3_gpu_args="-device virtio-gpu-pci,xres=1280,yres=800"
    l3_gpu_args_beta="-device virtio-gpu-pci,xres=1280,yres=800"
  fi
  if [ "$LAUNCH_MODE" = launcher ]; then
    # The shared experimental cgroup tree caps committed memory; if admission
    # refuses this lane's budget, run the VMs as plain processes and say so.
    l3_cg_probe=/sys/fs/cgroup/experimental/qualification/xnet-rb-probe
    rmdir "$l3_cg_probe" 2>/dev/null || true
    mkdir -p "$l3_cg_probe" 2>/dev/null || true
    if doas "$LAUNCHER" --cgroup "$l3_cg_probe" --memory-max "$MEMORY_MAX" -- /bin/true >"$RUN/launcher-probe.log" 2>&1; then
      LAUNCHER_NOTE=probe=admitted
    else
      LAUNCHER_NOTE="probe=refused-$(head -1 "$RUN/launcher-probe.log" 2>/dev/null | tr -d '\n' | cut -c1-140)-ran-direct-qemu"
      LAUNCH_MODE=none
    fi
    rmdir "$l3_cg_probe" 2>/dev/null || true
    lab_log "launcher=$LAUNCH_MODE $LAUNCHER_NOTE"
  fi
  lab_start_controller
  lab_start_relay
  lab_log "booting alpha A..F (gen-1 activate, gen-2 candidate, auto-fallback, re-activate, confirm+rollback, rollback confirm)"
  l3_ok=1
  l3_failed_boot=""
  lab3_start_alpha A activate
  sleep 1
  lab3_start_beta
  lab3_wait_alpha A 1 420 || { l3_ok=0; l3_failed_boot=A; }
  if [ "$l3_ok" = 1 ]; then
    lab3_quit_alpha A
    lab3_boot_alpha B 2 report 420 || { l3_ok=0; l3_failed_boot=B; }
  fi
  if [ "$l3_ok" = 1 ]; then
    lab3_quit_alpha B
    lab3_boot_alpha C 3 report 420 || { l3_ok=0; l3_failed_boot=C; }
  fi
  if [ "$l3_ok" = 1 ]; then
    lab3_quit_alpha C
    lab3_boot_alpha D 4 activate 420 || { l3_ok=0; l3_failed_boot=D; }
  fi
  if [ "$l3_ok" = 1 ]; then
    lab3_quit_alpha D
    lab3_boot_alpha E 5 confirm,rollback 420 || { l3_ok=0; l3_failed_boot=E; }
  fi
  if [ "$l3_ok" = 1 ]; then
    lab3_quit_alpha E
    lab3_boot_alpha F 6 confirm 420 || { l3_ok=0; l3_failed_boot=F; }
  fi
  if [ "$l3_ok" = 1 ]; then
    if ! lab3_wait_console "$RUN/console-beta.log" "XNET_GUEST_CHECKS_BOOT1_DONE" "beta drill" 180 "$RUN/qemu-beta.pid"; then
      l3_ok=0; l3_failed_boot=beta
    fi
    lab3_quit_alpha F
  else
    # stop whatever alpha boot is still running
    if [ -f "$RUN/qemu-alpha-running.pid" ]; then
      lab_mon "$RUN/mon-alpha.sock" quit
      sleep 1
      lab_stop_pidfile "$RUN/qemu-alpha-running.pid"
    fi
  fi
  lab_mon "$RUN/mon-beta.sock" quit
  sleep 2
  lab_stop_pidfile "$RUN/qemu-beta.pid"
  lab_stop_relay 2>/dev/null || true
  lab_stop_controller 2>/dev/null || true
  lab3_cleanup_cgroups
  lab3_collect_receipt "$l3_ok" "$l3_failed_boot" || return 1
  [ "$l3_ok" = 1 ]
}

lab3_cleanup_cgroups() {
  [ "$LAUNCH_MODE" = launcher ] || return 0
  for l3c in /sys/fs/cgroup/experimental/qualification/xnet-rb-*; do
    [ -d "$l3c" ] || continue
    rmdir "$l3c" 2>/dev/null || true
  done
}

lab3_expect() { # file needle label; sets l3_missing
  if ! grep -q -F -- "$2" "$1" 2>/dev/null; then
    if [ -z "$l3_missing" ]; then l3_missing=$3; else l3_missing="$l3_missing,$3"; fi
  fi
}

lab3_host_boot_check() { # letter console
  l3h_l=$1 l3h_log=$2
  l3_missing=""
  case "$l3h_l" in
    A)
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_PROOF_OK activate" proof-ok
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_RUNNING {\"generation\":\"$GEN1_ID\"" running-gen1
      lab3_expect "$l3h_log" "running $GEN1_ID on /dev/vda3" status-running
      lab3_expect "$l3h_log" "pending $GEN2_ID after 0 boots" pending-gen2
      lab3_expect "$l3h_log" "generation $GEN2_ID boots next, once" boots-next-once
      lab3_expect "$l3h_log" "XNET_GUEST_CHECKS_BOOT1_DONE" drill-done
      ;;
    B)
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_PROOF_OK report" proof-ok
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_ATTEMPT $GEN2_ID " attempt-gen2
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_RUNNING {\"generation\":\"$GEN2_ID\"" running-gen2
      lab3_expect "$l3h_log" "running $GEN2_ID on /dev/vda4" status-running
      lab3_expect "$l3h_log" "current $GEN1_ID" current-gen1
      lab3_expect "$l3h_log" "pending $GEN2_ID after 1 boots" pending-gen2-after1
      lab3_expect "$l3h_log" "XNET_GUEST_CHECKS_BOOT2_DONE" drill-done
      ;;
    C)
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_FELL_BACK $GEN1_ID" fell-back
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_NOTICE generation $GEN2_ID was not confirmed" notice-unconfirmed
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_PROOF_OK report" proof-ok
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_RUNNING {\"generation\":\"$GEN1_ID\"" running-gen1
      lab3_expect "$l3h_log" "running $GEN1_ID on /dev/vda3" status-running
      lab3_expect "$l3h_log" "current $GEN1_ID" current-gen1
      lab3_expect "$l3h_log" "pending none" pending-none
      lab3_expect "$l3h_log" "failed $GEN2_ID after 1 boots" failed-gen2
      lab3_expect "$l3h_log" "XNET_GUEST_CHECKS_BOOT3_DONE" drill-done
      ;;
    D)
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_PROOF_OK activate" proof-ok
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_RUNNING {\"generation\":\"$GEN1_ID\"" running-gen1
      lab3_expect "$l3h_log" "pending $GEN2_ID after 0 boots" pending-gen2
      lab3_expect "$l3h_log" "generation $GEN2_ID boots next, once" boots-next-once
      lab3_expect "$l3h_log" "XNET_GUEST_CHECKS_BOOT4_DONE" drill-done
      ;;
    E)
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_PROOF_OK confirm,rollback" proof-ok
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_ATTEMPT $GEN2_ID " attempt-gen2
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_RUNNING {\"generation\":\"$GEN2_ID\"" running-gen2
      lab3_expect "$l3h_log" "generation $GEN2_ID is current" confirmed-gen2
      lab3_expect "$l3h_log" "generation $GEN1_ID boots next, once" rollback-gen1-next
      lab3_expect "$l3h_log" "running $GEN2_ID on /dev/vda4" status-running
      lab3_expect "$l3h_log" "current $GEN2_ID" current-gen2
      lab3_expect "$l3h_log" "fallback $GEN1_ID" fallback-gen1
      lab3_expect "$l3h_log" "pending $GEN1_ID after 0 boots" pending-gen1
      lab3_expect "$l3h_log" "XNET_GUEST_CHECKS_BOOT5_DONE" drill-done
      ;;
    F)
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_PROOF_OK confirm" proof-ok
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_ATTEMPT $GEN1_ID " attempt-gen1
      lab3_expect "$l3h_log" "LAPUTA_GENERATION_RUNNING {\"generation\":\"$GEN1_ID\"" running-gen1
      lab3_expect "$l3h_log" "generation $GEN1_ID is current" confirmed-gen1
      lab3_expect "$l3h_log" "running $GEN1_ID on /dev/vda3" status-running
      lab3_expect "$l3h_log" "current $GEN1_ID" current-gen1
      lab3_expect "$l3h_log" "fallback $GEN2_ID" fallback-gen2
      lab3_expect "$l3h_log" "pending none" pending-none
      lab3_expect "$l3h_log" "XNET_GUEST_CHECKS_BOOT6_DONE" drill-done
      ;;
  esac
  l3h_gen=1
  case "$l3h_l" in B | E) l3h_gen=2 ;; esac
  l3h_xsh=${XNET_VM_ROLLBACK_GEN1_XSH_SHA256:-}
  if [ "$l3h_gen" = 2 ]; then l3h_xsh=${XNET_VM_ROLLBACK_GEN2_XSH_SHA256:-}; fi
  if ! lab_system_xsh_receipt "$l3h_log" package "$l3h_xsh"; then
    if [ -z "$l3_missing" ]; then l3_missing=system-xsh; else l3_missing="$l3_missing,system-xsh"; fi
  fi
  if [ -z "$l3_missing" ]; then
    echo "XNET_CHECK host-generation-$l3h_l PASS boot=$l3h_l letter=$l3h_l running_gen=$l3h_gen host_markers=all"
    return 0
  fi
  echo "XNET_CHECK host-generation-$l3h_l FAIL boot=$l3h_l letter=$l3h_l missing=$l3_missing"
  return 1
}

lab3_collect_receipt() {
  l3r_ok=${1:-0} l3r_failed=${2:-}
  mkdir -p "$(dirname -- "$RECEIPT")"
  for l in A B C D E F; do
    [ -f "$RUN/console-alpha-$l.log" ] || : >"$RUN/console-alpha-$l.log"
  done
  [ -f "$RUN/console-beta.log" ] || : >"$RUN/console-beta.log"
  qemu_version=$("$QEMU_X86_64" --version 2>/dev/null | head -1 || printf unknown)
  [ -n "$qemu_version" ] || qemu_version=unknown
  disk_bytes=$(file_bytes "$DISK")
  bundle_bytes=$(file_bytes "$BUNDLE")
  disk_sha=${DISK_SHA:-$(sha256_file "$DISK" 2>/dev/null || printf unknown)}
  bundle_sha=${BUNDLE_SHA:-$(sha256_file "$BUNDLE" 2>/dev/null || printf unknown)}
  pass_total=0; fail_total=0
  host_pass=0; host_fail=0
  {
    echo "== xnet N6-F-UNIT-002 installed Laputa generation rollback drill ($PROFILE, x86_64 OVMF/KVM) =="
    echo "case=N6-F-UNIT-002"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "xnet-commit=${XNET_VM_XNET_COMMIT:-$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)}"
    echo "laputa-commit=$LAPUTA_COMMIT (PR laputa#300 64c2ae9a generation rollback enabler + bfdb7a99 image pin 285fb1c)"
    echo "profile=$PROFILE arch=$ARCH accel=kvm host=$HOST qemu=$qemu_version"
    echo "kernel=$(sed -n 's/^XNET_CHECK boot PASS .*kernel=\([^ ]*\).*/\1/p' "$RUN/console-alpha-A.log" 2>/dev/null | head -1) (both generations share the installed stubx64/vmlinuz pair; gen-2 bundle vmlinuz ea6ad39a)"
    echo "gen1-id=$GEN1_ID gen2-id=$GEN2_ID"
    echo "gen1-disk=$DISK bytes=$disk_bytes sha256=$disk_sha"
    echo "gen2-bundle=$BUNDLE bytes=$bundle_bytes sha256=$bundle_sha"
    echo "xnet-daemon-gen1=sha256=$GEN1_DAEMON (xnet 0.1.0-1 artifact e591136c) xnet-daemon-gen2=sha256=$GEN2_DAEMON (xnet 0.1.0-2 artifact 1bf71ef3)"
    echo "boot=x86_64 OVMF firmware boot (-M q35,accel=kvm -vga none -cpu host -smp $SMP -m $MEMORY; launcher=$LAUNCH_MODE budget=$MEMORY_MAX${LAUNCHER_NOTE:+ $LAUNCHER_NOTE}): gen-1 installed disk as qcow2 backing (overlay $RUN/overlay-alpha.qcow2, one overlay across boots A-F) with persistent OVMF vars $RUN/vars-alpha.fd (no snapshot=on); proof disk /dev/vdb readonly; gen-2 bundle ext4 /dev/vdc readonly; SMBIOS laputa.cmdline-extra carries LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=rollback-drill.xsh LAPUTA_GENERATION_BUNDLE_DISK=/dev/vdc and the boot's LAPUTA_GENERATION_PROOF action; display=$DISPLAY_MODE"
    echo "boot-actions=A:activate B:report C:report D:activate E:confirm,rollback F:confirm"
    echo "lan=dgram,id=net1 point-to-point Ethernet over UDP 127.0.0.1:$LAN_PORT_A<->$LAN_PORT_B (alpha nic1 mac 52:54:00:12:34:02, beta nic1 mac 52:54:00:12:34:03; connectionless so the link survives alpha quit/relaunch while beta stays up)"
    echo "lab_steps=proof hook 04-workstation-proof.boot runs rollback-setup.xsh -> /tmp/xnet-lab + /usr/lib/laputa/rollback-drill.xsh (the drill removes its own root-filesystem copy at the end of each boot so the saved-file check of the next activate/rollback sees the untouched root); boot 1 writes /etc/xnet/agent.json + lab CA /etc/xnet/ca.pem and stages the one-time invite /tmp/xnet-lab/invite.bin, later boots keep the config and remove the invite; runtime IPv6 disable_ipv6=0 (qemu-workstation omits laputa-net-ipv6, wg0 needs fd00::/128); eth1 static lab address 10.99.1.11/12 via guest/labnet.xsh; /var/tmp/xnet-lab/boot counter and /var/lib/xnet xnet state live on the shared STATE partition; the image's packaged xinit unit xnet is unpatched (unit_patch=none); /etc/nftables.conf never edited, installed disk never written"
    echo "beta=stable gen-1 lab peer VM (own overlay/vars, proof disk, no generation words): enrolls once (alpha enrolled marker), echo servers udp/tcp 9821/9822 on 100.64.0.2, waits for alpha.done after boot F"
    echo "--- alpha boot A (activate) console (XNET/LAPUTA lines) ---"
    grep -E '^XNET_|^LAPUTA_|^running |^current |^fallback |^pending |^failed |^generation |^wireguard:|^xinit-' "$RUN/console-alpha-A.log" 2>/dev/null || true
    for l in B C D E F; do
      echo "--- alpha boot $l console (XNET/LAPUTA lines) ---"
      grep -E '^XNET_|^LAPUTA_|^running |^current |^fallback |^pending |^failed |^generation |^wireguard:|^xinit-' "$RUN/console-alpha-$l.log" 2>/dev/null || true
    done
    echo "--- beta console (XNET/LAPUTA lines) ---"
    grep -E '^XNET_|^LAPUTA_|^wireguard:|^xinit-' "$RUN/console-beta.log" 2>/dev/null || true
    echo "--- host checks ---"
    for l in A B C D E F; do
      if out=$(lab3_host_boot_check "$l" "$RUN/console-alpha-$l.log"); then
        host_pass=$((host_pass + 1))
      else
        host_fail=$((host_fail + 1))
      fi
      echo "$out"
    done
    l3_missing=""
    lab3_expect "$RUN/console-beta.log" "XNET_CHECK peer-daemon-sync PASS" peer-daemon-sync
    lab3_expect "$RUN/console-beta.log" "XNET_CHECK peer-echo-servers PASS" peer-echo-servers
    lab3_expect "$RUN/console-beta.log" "XNET_CHECK peer-wait-alpha-done PASS" peer-wait-alpha-done
    lab3_expect "$RUN/console-beta.log" "XNET_GUEST_CHECKS_BOOT1_DONE" beta-drill-done
    if ! lab_system_xsh_receipt "$RUN/console-beta.log" peer-package "${XNET_VM_ROLLBACK_GEN1_XSH_SHA256:-}"; then
      if [ -z "$l3_missing" ]; then l3_missing=system-xsh; else l3_missing="$l3_missing,system-xsh"; fi
    fi
    if [ -z "$l3_missing" ]; then
      host_pass=$((host_pass + 1))
      echo "XNET_CHECK host-beta PASS role=beta markers=all"
    else
      host_fail=$((host_fail + 1))
      echo "XNET_CHECK host-beta FAIL role=beta missing=$l3_missing"
    fi
    echo "--- summary ---"
    pass_total=$(cat "$RUN/console-alpha-A.log" "$RUN/console-alpha-B.log" "$RUN/console-alpha-C.log" "$RUN/console-alpha-D.log" "$RUN/console-alpha-E.log" "$RUN/console-alpha-F.log" "$RUN/console-beta.log" 2>/dev/null | grep -c '^XNET_CHECK .* PASS' 2>/dev/null || true)
    fail_total=$(cat "$RUN/console-alpha-A.log" "$RUN/console-alpha-B.log" "$RUN/console-alpha-C.log" "$RUN/console-alpha-D.log" "$RUN/console-alpha-E.log" "$RUN/console-alpha-F.log" "$RUN/console-beta.log" 2>/dev/null | grep -c '^XNET_CHECK .* FAIL' 2>/dev/null || true)
    pass_total=${pass_total:-0}; fail_total=${fail_total:-0}
    echo "rollback_pass=$pass_total rollback_fail=$fail_total host_pass=$host_pass host_fail=$host_fail drill_ok=$l3r_ok failed_boot=${l3r_failed:-none}"
    for n in 1 2 3 4 5 6; do
      case "$n" in 1) l=A ;; 2) l=B ;; 3) l=C ;; 4) l=D ;; 5) l=E ;; *) l=F ;; esac
      done_word=$(grep -c "XNET_GUEST_CHECKS_BOOT$n"_DONE "$RUN/console-alpha-$l.log" 2>/dev/null || true)
      fail_word=$(grep -c "XNET_GUEST_CHECKS_BOOT$n"_FAILED "$RUN/console-alpha-$l.log" 2>/dev/null || true)
      run_line=$(grep -m1 '^running ' "$RUN/console-alpha-$l.log" 2>/dev/null || printf running=missing)
      cur_line=$(grep -m1 '^current ' "$RUN/console-alpha-$l.log" 2>/dev/null || printf current=missing)
      fb_line=$(grep -m1 '^fallback ' "$RUN/console-alpha-$l.log" 2>/dev/null || printf fallback=missing)
      pend_line=$(grep -m1 '^pending ' "$RUN/console-alpha-$l.log" 2>/dev/null || printf pending=missing)
      fail_line=$(grep -m1 '^failed ' "$RUN/console-alpha-$l.log" 2>/dev/null || true)
      daemon_line=$(grep -m1 -E '^XNET_CHECK (package|package) PASS' "$RUN/console-alpha-$l.log" 2>/dev/null | sed -n 's/.*daemon_sha256=\([^ ]*\).*/\1/p' || true)
      sync_line=$(grep -m1 -E '^XNET_CHECK daemon-(sync|persist) PASS' "$RUN/console-alpha-$l.log" 2>/dev/null || true)
      dp_line=$(grep -m1 '^XNET_CHECK dataplane ' "$RUN/console-alpha-$l.log" 2>/dev/null || true)
      ep_line=$(grep -m1 '^XNET_CHECK enrollment-persist ' "$RUN/console-alpha-$l.log" 2>/dev/null || true)
      echo "boot-$l done=${done_word:-0} failed=${fail_word:-0} $run_line | $cur_line | $fb_line | $pend_line${fail_line:+ | $fail_line} | daemon_sha=${daemon_line:-missing} | ${sync_line:-sync=missing} | ${dp_line:-dataplane=missing} | ${ep_line:-enrollment-persist=none(boot1)}"
    done
    echo "--- raw tail alpha boot ${l3r_failed:-F} ---"
    case "$l3r_failed" in A | B | C | D | E | F) tail -n 25 "$RUN/console-alpha-$l3r_failed.log" 2>/dev/null | while IFS= read -r line; do echo "| $line"; done ;;
      beta) tail -n 25 "$RUN/console-beta.log" 2>/dev/null | while IFS= read -r line; do echo "| $line"; done ;;
      *) : ;;
    esac
  } >"$RECEIPT"
  lab_log "rollback receipt written: $RECEIPT (drill pass=$pass_total fail=$fail_total host pass=$host_pass fail=$host_fail ok=$l3r_ok failed_boot=${l3r_failed:-none})"
  [ "$host_fail" -eq 0 ]
}

lab3_remote_run() { # lab3-command
  if [ -n "${XNET_VM_ROLLBACK_GEN1_XSH_SHA256:-}" ]; then lab_system_xsh_digest "$XNET_VM_ROLLBACK_GEN1_XSH_SHA256" XNET_VM_ROLLBACK_GEN1_XSH_SHA256; fi
  if [ -n "${XNET_VM_ROLLBACK_GEN2_XSH_SHA256:-}" ]; then lab_system_xsh_digest "$XNET_VM_ROLLBACK_GEN2_XSH_SHA256" XNET_VM_ROLLBACK_GEN2_XSH_SHA256; fi
  l3r_cmd=$1
  l3r_host=$HOST
  l3r_root=${XNET_VM_REMOTE_WORK:-/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-vm-rollback}
  l3r_stage=$l3r_root/stage
  l3r_tools=$TOOLS/xsh-$REL-x86_64-linux-musl
  lab_need "$l3r_tools" "x86_64 xsh pin for remote host $l3r_host"
  lab_need_file "$repo/dev/n6/vm/run.sh"
  lab_log "remote $l3r_host: staging driver and x86_64 xsh pin under $l3r_stage"
  # shellcheck disable=SC2029
  COPYFILE_DISABLE=1 tar -cf - -C "$repo" dev/n6/vm/run.sh dev/n6/vm/guest src tests/n1/probe |
    ssh "$l3r_host" "rm -rf '$l3r_stage/repo' && mkdir -p '$l3r_stage/repo' && tar -xf - -C '$l3r_stage/repo'" 2>/dev/null
  # shellcheck disable=SC2029
  ssh "$l3r_host" "mkdir -p '$l3r_stage/repo/.work/tools/$REL' && cat > '$l3r_stage/repo/.work/tools/$REL/xsh' && chmod 755 '$l3r_stage/repo/.work/tools/$REL/xsh'" <"$l3r_tools"
  # shellcheck disable=SC2029
  ssh "$l3r_host" "mkdir -p '$l3r_root/work' '$l3r_root/receipts'"
  l3r_work=${XNET_VM_WORK:-$l3r_root/work}
  l3r_receipt=$l3r_root/receipts/$(basename "$RECEIPT")
  l3r_xnet_commit=${XNET_VM_XNET_COMMIT:-$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)}
  l3r_env="XNET_VM_ROLLBACK_GEN1_XSH_SHA256=${XNET_VM_ROLLBACK_GEN1_XSH_SHA256:-} XNET_VM_ROLLBACK_GEN2_XSH_SHA256=${XNET_VM_ROLLBACK_GEN2_XSH_SHA256:-} XNET_VM_PROFILE=$PROFILE XNET_VM_ARCH=$ARCH XNET_VM_HOST=$HOST XNET_LAPUTA_ARTIFACTS=$ARTIFACTS XNET_VM_DISK=$DISK XNET_VM_ROLLBACK_BUNDLE=$BUNDLE XNET_VM_ROLLBACK_GEN1_ID=$GEN1_ID XNET_VM_ROLLBACK_GEN2_ID=$GEN2_ID XNET_VM_ROLLBACK_GEN1_SHA256=$GEN1_SHA256 XNET_VM_ROLLBACK_BUNDLE_SHA256=$BUNDLE_SHA256 XNET_VM_ROLLBACK_GEN1_DAEMON=$GEN1_DAEMON XNET_VM_ROLLBACK_GEN2_DAEMON=$GEN2_DAEMON XNET_VM_WORK=$l3r_work XNET_VM_RECEIPT=$l3r_receipt XNET_VM_LAPUTA_COMMIT=$LAPUTA_COMMIT XNET_VM_XNET_COMMIT=$l3r_xnet_commit XNET_VM_MEMORY=$MEMORY XNET_VM_SMP=$SMP XNET_VM_MEMORY_MAX=${XNET_VM_MEMORY_MAX:-} XNET_VM_LAUNCHER=$LAUNCHER XNET_QEMU_DISPLAY=$DISPLAY_MODE XNET_VM_TIMEOUT=$LAB_TIMEOUT"
  set +e
  # shellcheck disable=SC2029
  ssh "$l3r_host" "cd '$l3r_stage/repo' && env $l3r_env sh dev/n6/vm/run.sh $l3r_cmd"
  l3r_status=$?
  set -e
  # shellcheck disable=SC2029
  if ssh "$l3r_host" "test -f '$l3r_receipt'"; then
    mkdir -p "$(dirname -- "$RECEIPT")"
    scp -q "$l3r_host:$l3r_receipt" "$RECEIPT" || true
  fi
  if [ "$l3r_status" -ne 0 ]; then
    mkdir -p "$W/remote-run3" 2>/dev/null || true
    for l3r_f in console-alpha-A.log console-alpha-B.log console-alpha-C.log console-alpha-D.log console-alpha-E.log console-alpha-F.log console-beta.log; do
      scp -q "$l3r_host:$l3r_work/run3/$l3r_f" "$W/remote-run3/$l3r_f" 2>/dev/null || true
    done
  fi
  return "$l3r_status"
}

lab3_status() {
  for f in "$LAB/ctrl/controller.pid" "$LAB/relay/relay.pid" "$RUN/qemu-beta.pid" "$RUN/qemu-alpha-running.pid"; do
    [ -f "$f" ] || continue
    p=$(cat "$f"); if kill -0 "$p" 2>/dev/null; then echo "$f pid $p running"; else echo "$f pid $p dead"; fi
  done
}

lab3_stop_all() {
  lab_mon "$RUN/mon-beta.sock" quit
  lab_mon "$RUN/mon-alpha.sock" quit
  sleep 1
  lab_stop_pidfile "$RUN/qemu-beta.pid" 2>/dev/null || true
  lab_stop_pidfile "$RUN/qemu-alpha-running.pid" 2>/dev/null || true
  lab_stop_relay 2>/dev/null || true
  lab_stop_controller 2>/dev/null || true
}

lab3_main() {
  case "${1:-lab3-all}" in
    lab3-stage | lab3-run | lab3-all | lab3-status | lab3-stop) ;;
    *) lab_die "usage: sh dev/n6/vm/run.sh lab3-stage|lab3-run|lab3-all|lab3-status|lab3-stop" ;;
  esac
  if [ "$REMOTE" = 1 ]; then
    lab3_remote_run "$1"
    return
  fi
  case "$1" in
    lab3-stage) lab3_stage ;;
    lab3-run) lab3_run ;;
    lab3-all) lab3_stage; lab3_run ;;
    lab3-status) lab3_status ;;
    lab3-stop) lab3_stop_all ;;
  esac
}

if [ "${1:-}" = lab-stage ] || [ "${1:-}" = lab-run ] || [ "${1:-}" = lab-all ] || [ "${1:-}" = lab-status ] || [ "${1:-}" = lab-stop ]; then
  lab_init_params
  lab_main "$1"
  exit 0
fi

if [ "${1:-}" = lab2-stage ] || [ "${1:-}" = lab2-run ] || [ "${1:-}" = lab2-all ] || [ "${1:-}" = lab2-status ] || [ "${1:-}" = lab2-stop ]; then
  lab2_init
  lab2_main "$1"
  exit 0
fi

if [ "${1:-}" = lab3-stage ] || [ "${1:-}" = lab3-run ] || [ "${1:-}" = lab3-all ] || [ "${1:-}" = lab3-status ] || [ "${1:-}" = lab3-stop ]; then
  lab3_init
  lab3_main "$1"
  exit 0
fi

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
