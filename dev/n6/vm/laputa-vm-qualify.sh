#!/bin/sh
# N6-F-UNIT-003 stage-1 installed-VM qualification driver (aarch64, qemu-maintained).
#
# Boots two QEMU/HVF guests from the installed Laputa aarch64 disk left by
# `make installer-qemu-test INSTALLER_PROFILE=qemu-maintained ARCH=aarch64`
# (the disk carries the CI proof hooks): alpha = the installed Laputa node
# under test, beta = lab peer (second guest from the same disk). Both guests
# run the xnet daemon from the proof hook (no orchestration from the host
# inside the guest). The host runs the lab controller and relay on loopback
# (reachable from the guests through slirp at 10.0.2.2), drives the QEMU
# monitor events (link flap, relay restart, stop/cont suspend), captures the
# alpha underlay NIC for zero-plaintext, and writes the receipt.
#
# Usage: sh dev/n6/vm/laputa-vm-qualify.sh stage|run|all|status|stop
# Safety: loopback-only; no host routes, interfaces or DNS are touched; every
# VM disk is disposable (`snapshot=on`); scratch lives under .work/tmp/n6-vm.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
gitdir=$(git -C "$repo" rev-parse --git-common-dir)
case "$gitdir" in /*) ;; *) gitdir="$repo/$gitdir" ;; esac
main_root=$(CDPATH='' cd -- "$(dirname -- "$gitdir")" && pwd)

W=${XNET_VM_WORK:-$repo/.work/tmp/n6-vm}
LAPUTA=${XNET_LAPUTA_DIR:-$main_root/../laputa}
LAPUTA=$(CDPATH='' cd -- "$LAPUTA" 2>/dev/null && pwd || printf '%s' "$LAPUTA")
DISK=$LAPUTA/target/laputa-installer-aarch64-qemu/laputa-target.img
KERNEL=$LAPUTA/target/laputa/qemu-maintained/current/vmlinuz
REL=release-34d13701b43f9850420efc98e68b0f87bec74565
TOOLS=$main_root/.work/tools/$REL
XSH_D=$TOOLS/xsh
XSH_G=$TOOLS/xsh-$REL-aarch64-linux-musl
ADAPTER=${XNET_VM_ADAPTER:-$W/build/xnet-adapter}
MKFS=${XNET_MKFS:-/opt/homebrew/opt/e2fsprogs/sbin/mke2fs}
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

log() { printf '%s\n' "laputa-vm: $*"; }
die() { printf '%s\n' "laputa-vm: $*" >&2; exit 1; }
need() { [ -x "$1" ] || die "missing executable $1${2:+ ($2)}"; }
need_file() { [ -f "$1" ] || die "missing file $1${2:+ ($2)}"; }

need_xsh() {
  [ -x "$XSH_D" ] || die "missing darwin xsh pin at $XSH_D (run dev/acquire)"
  [ -x "$XSH_G" ] || die "missing aarch64 xsh pin at $XSH_G"
}

stop_pidfile() {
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

port_z() {
  nc -z 127.0.0.1 "$1" >/dev/null 2>&1
}

wait_port() { # port label timeout-deciseconds
  wp_port=$1; wp_label=$2; wp_n=${3:-100}; wp_i=0
  while ! port_z "$wp_port"; do
    wp_i=$((wp_i + 1))
    [ "$wp_i" -lt "$wp_n" ] || die "$wp_label did not listen on 127.0.0.1:$wp_port"
    sleep 0.1
  done
}

wait_port_closed() {
  wpc_port=$1; wpc_n=${2:-100}; wpc_i=0
  while port_z "$wpc_port"; do
    wpc_i=$((wpc_i + 1))
    [ "$wpc_i" -lt "$wpc_n" ] || die "port $wpc_port did not close"
    sleep 0.1
  done
}

start_relay() {
  rm -f "$LAB/relay.stop"
  "$XSH_D" "$repo/src/relay/relay.xsh" --config "$LAB/relay/relay.json" --stop-file "$LAB/relay.stop" \
    >"$LAB/relay/relay.log" 2>&1 &
  echo $! >"$LAB/relay/relay.pid"
  wait_port "$RELAY_PORT" relay
}

stop_relay() {
  : >"$LAB/relay.stop"
  stop_pidfile "$LAB/relay/relay.pid"
  wait_port_closed "$RELAY_PORT"
  rm -f "$LAB/relay/relay.pid"
}

start_controller() {
  rm -f "$LAB/ctrl/ready" "$LAB/ctrl/stop"
  "$XSH_D" "$repo/src/control/controller.xsh" serve --config "$LAB/ctrl/controller.json" \
    --stop-file "$LAB/ctrl/stop" --ready-file "$LAB/ctrl/ready" >"$LAB/ctrl/controller.log" 2>&1 &
  echo $! >"$LAB/ctrl/controller.pid"
  i=0
  while [ ! -f "$LAB/ctrl/ready" ]; do
    i=$((i + 1)); [ "$i" -lt 150 ] || { cat "$LAB/ctrl/controller.log" >&2; die "controller did not become ready"; }
    sleep 0.1
  done
  wait_port "$CTRL_PORT" controller
}

stop_controller() {
  : >"$LAB/ctrl/stop"
  stop_pidfile "$LAB/ctrl/controller.pid"
  wait_port_closed "$CTRL_PORT"
  rm -f "$LAB/ctrl/controller.pid"
}

gen_certs() {
  C=$LAB/certs
  rm -rf "$C"; mkdir -p "$C"; chmod 700 "$C"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$C/ca.key" -out "$C/ca.pem" -days 365 \
    -subj "/CN=xnet-vm-ca" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  [ -s "$C/ca.pem" ] || die "CA generation failed"
  CA_SHA256=$(openssl dgst -sha256 -binary "$C/ca.pem" | openssl base64 -A)
  [ -n "$CA_SHA256" ] || die "CA digest failed"
  chmod 600 "$C/ca.key"
  for name in ctrl "$RELAY_NAME"; do
    case "$name" in ctrl) chain=$C/chain.pem; key=$C/srv.key ;; *) chain=$C/chain-$name.pem; key=$C/srv-$name.key ;; esac
    openssl req -newkey rsa:2048 -nodes -keyout "$key" -out "$C/$name.csr" -subj "/CN=$name" >/dev/null 2>&1
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$name" >"$C/$name.ext"
    openssl x509 -req -in "$C/$name.csr" -CA "$C/ca.pem" -CAkey "$C/ca.key" -CAcreateserial -out "$chain" -days 30 -extfile "$C/$name.ext" >/dev/null 2>&1
    [ -s "$chain" ] || die "leaf certificate failed for $name"
    chmod 600 "$key"
    rm -f "$C/$name.csr" "$C/$name.ext"
  done
  RELAY_GRANT_KEY=$(openssl rand -base64 32 | tr -d '\n')
}

write_configs() {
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

write_agent_config() { # role out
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

write_lab_env() { # role out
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

stage() {
  need_xsh
  need_file "$DISK" "installed laputa disk (run laputa installer-qemu-test first)"
  need_file "$KERNEL" "installed kernel"
  need "$ADAPTER" "aarch64 xnet-adapter (build with the arm64 ctrs image)"
  need "$MKFS" "e2fsprogs mke2fs"
  need_file "$here/guest/setup.xsh" "guest setup script"
  need_file "$here/guest/xnet-drill.xsh" "guest drill script"
  case "$here" in
    */.work/wt/*) : ;;
  esac
  # 1) host lab: certs, configs, invites (invite opens the registry DB directly; serve starts in run)
  stop_controller 2>/dev/null || true
  stop_relay 2>/dev/null || true
  mkdir -p "$LAB"
  rm -f "$LAB/ctrl/registry.sqlite" "$LAB/ctrl/registry.sqlite-wal" "$LAB/ctrl/registry.sqlite-shm"
  gen_certs
  C=$LAB/certs
  write_configs
  for role in alpha beta; do
    "$XSH_D" "$repo/src/control/controller.xsh" invite --config "$LAB/ctrl/controller.json" \
      --device "$role" --ttl-ms 3600000 --name "inv-$role" --out "$LAB/invite-$role.bin" >"$LAB/invite-$role.log" 2>&1 ||
      die "controller invite failed for $role"
    chmod 600 "$LAB/invite-$role.bin"
    [ -s "$LAB/invite-$role.bin" ] || die "invite not written for $role"
  done
  cat >"$LAB/policy-all.json" <<'EOF'
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$LAB/policy-all.json"
  "$XSH_D" "$repo/src/control/controller.xsh" policy-set --config "$LAB/ctrl/controller.json"     --policy "$LAB/policy-all.json" >"$LAB/policy-set.log" 2>&1 || die "controller policy-set allow-all failed"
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
    mkdir -p "$P/payload/src"
    git -C "$repo" archive HEAD src | tar -x -C "$P/payload/src"
    cp "$repo/tests/n1/probe" "$P/payload/tools/probe"
    cp "$repo/tests/netns/net_bench" "$P/payload/tools/net_bench"
    cp "$repo/tests/netns/dns_client" "$P/payload/tools/dns_client"
    cp "$repo/tests/netns/dns_stub" "$P/payload/tools/dns_stub"
    cp "$C/ca.pem" "$P/payload/certs/ca.pem"
    write_agent_config "$role" "$P/payload/config/agent.json"
    cp "$LAB/invite-$role.bin" "$P/payload/invite.bin"
    chmod 600 "$P/payload/invite.bin" "$P/payload/config/agent.json"
    if [ "$role" = beta ]; then
      mkdir -p "$P/payload/ssh"; chmod 700 "$P/payload/ssh"
      cp "$LAB/ssh/id_ed25519" "$P/payload/ssh/id_ed25519"
      chmod 600 "$P/payload/ssh/id_ed25519"
    fi
    write_lab_env "$role" "$P/payload/lab.env"
    chmod 600 "$P/payload/lab.env"
    chmod 755 "$P/payload/bin/xsh" "$P/payload/bin/xnet-adapter"
    img=$LAB/proof-$role.img
    rm -f "$img"; truncate -s $((PROOF_SIZE_BLOCKS * 1024)) "$img"
    "$MKFS" -q -t ext4 -b 1024 -F -L XNETLAB -d "$P" "$img" >/dev/null 2>&1 || die "mke2fs failed for $role"
    log "proof disk staged: $img ($(wc -c <"$img" | tr -d ' ') bytes) role=$role marker=$(sed -n 's/^XNET_MARKER=//p' "$P/payload/lab.env")"
  done
  log "stage complete: proof disks + lab configs under $LAB (controller/relay start in run)"
}

mon() { # socket command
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

wait_console() { # file pattern label timeout-seconds
  wc_file=$1; wc_pat=$2; wc_label=$3; wc_t=${4:-120}; wc_i=0
  while ! grep -q "$wc_pat" "$wc_file" 2>/dev/null; do
    wc_i=$((wc_i + 1))
    if [ "$wc_i" -ge $((wc_t * 4)) ]; then
      printf '%s\n' "laputa-vm: last console lines from $wc_file:" >&2
      tail -n 25 "$wc_file" >&2 2>/dev/null || true
      die "timeout waiting for $wc_label ($wc_pat) in $wc_file"
    fi
    sleep 0.25
  done
}

handle_event() { # name
  he=$1
  for role in alpha beta; do
    clog=$RUN/console-$role.log
    if grep -q "XNET_EVENT $he" "$clog" 2>/dev/null && [ ! -f "$RUN/handled-$he-$role" ]; then
      : >"$RUN/handled-$he-$role"
      log "event $he from $role"
      case "$he" in
        flap-ready)
          mon "$RUN/mon-alpha.sock" "set_link nic1 off" ;;
        relay-restart-request)
          stop_relay; sleep 1; start_relay; log "relay restarted (pid $(cat "$LAB/relay/relay.pid"))" ;;
        link-restore-request)
          mon "$RUN/mon-alpha.sock" "set_link nic1 on" ;;
        suspend-request)
          mon "$RUN/mon-alpha.sock" "stop"; sleep 6; mon "$RUN/mon-alpha.sock" "cont"; log "suspend stop/cont sent (6 s)" ;;
        *) : ;;
      esac
    fi
  done
}

run() {
  need_xsh
  [ -f "$LAB/proof-alpha.img" ] && [ -f "$LAB/proof-beta.img" ] || die "run stage first"
  need_file "$DISK"; need_file "$KERNEL"
  need "$QEMU_AARCH64"
  rm -rf "$RUN"; mkdir -p "$RUN"
  rm -f "$LAB/relay.stop" "$LAB/ctrl/stop"
  C=$LAB/certs
  start_controller
  start_relay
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
    log "started $role qemu pid $(cat "$RUN/qemu-$role.pid")"
  }
  start_vm alpha listen
  sleep 1
  start_vm beta connect
  wait_console "$RUN/console-alpha.log" "XNET_CHECK boot PASS" "alpha boot" 180
  wait_console "$RUN/console-beta.log" "XNET_CHECK boot PASS" "beta boot" 180
  log "both guests booted"
  deadline=$(($(date +%s) + ${XNET_VM_TIMEOUT:-420}))
  while :; do
    handle_event flap-ready
    handle_event relay-restart-request
    handle_event link-restore-request
    handle_event suspend-request
    if grep -q "XNET_GUEST_CHECKS_DONE\|XNET_GUEST_CHECKS_FAILED" "$RUN/console-alpha.log" 2>/dev/null; then
      log "alpha drill finished"
      break
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then log "timeout waiting for alpha drill (continuing to receipt)"; break; fi
    if ! kill -0 "$(cat "$RUN/qemu-alpha.pid")" 2>/dev/null; then log "alpha qemu exited unexpectedly"; break; fi
    sleep 0.5
  done
  # let beta report, then quit both VMs
  sleep 3
  mon "$RUN/mon-alpha.sock" quit
  mon "$RUN/mon-beta.sock" quit
  sleep 2
  stop_pidfile "$RUN/qemu-alpha.pid"; stop_pidfile "$RUN/qemu-beta.pid"
  # stop host lab
  stop_relay 2>/dev/null || true
  stop_controller 2>/dev/null || true
  collect_receipt
}

collect_receipt() {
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
    echo "qualification_claim=installed-VM stage-1 receipt; lab-only scratch config under /tmp/xnet-lab; no installed-system change except /tmp and /usr/lib/laputa/xnet-drill.xsh (disposable snapshot=on VM)"
    echo "--- alpha console (XNET lines) ---"
    grep -E '^XNET_|^LAPUTA_|wireguard:' "$RUN/console-alpha.log" 2>/dev/null || true
    echo "--- beta console (XNET lines) ---"
    grep -E '^XNET_|^LAPUTA_' "$RUN/console-beta.log" 2>/dev/null || true
    echo "--- host checks ---"
    echo "XNET_CHECK zero-plaintext-host $zpt marker=$marker pcap=$RUN/alpha-underlay.pcap bytes=$(wc -c <"$RUN/alpha-underlay.pcap" 2>/dev/null | tr -d ' ' || printf 0)"
    echo "--- summary ---"
    echo "alpha_pass=$pass_a alpha_fail=$fail_a alpha_unsupported=$unsup_a beta_pass=$pass_b beta_fail=$fail_b zero_plaintext=$zpt"
  } >"$RECEIPT"
  log "receipt written: $RECEIPT (alpha pass=$pass_a fail=$fail_a unsup=$unsup_a; beta pass=$pass_b fail=$fail_b; zero-plaintext=$zpt)"
}

status() {
  for f in "$LAB/ctrl/controller.pid" "$LAB/relay/relay.pid" "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid"; do
    [ -f "$f" ] || continue
    p=$(cat "$f"); if kill -0 "$p" 2>/dev/null; then echo "$f pid $p running"; else echo "$f pid $p dead"; fi
  done
}

stop_all() {
  for f in "$RUN/qemu-alpha.pid" "$RUN/qemu-beta.pid"; do
    [ -f "$f" ] && mon "$RUN/mon-$(basename "$f" .pid | sed 's/qemu-//').sock" quit
  done
  sleep 1
  stop_pidfile "$RUN/qemu-alpha.pid" 2>/dev/null || true
  stop_pidfile "$RUN/qemu-beta.pid" 2>/dev/null || true
  stop_relay 2>/dev/null || true
  stop_controller 2>/dev/null || true
}

case "${1:-all}" in
  stage) stage ;;
  run) run ;;
  all) stage; run ;;
  status) status ;;
  stop) stop_all ;;
  *) die "usage: $0 stage|run|all|status|stop" ;;
esac
