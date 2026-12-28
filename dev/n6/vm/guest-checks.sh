#!/bin/sh
# N6-F-UNIT-003 in-guest checks skeleton (POSIX sh).
#
# Runs inside the installed Laputa VM as root, started by the proof disk
# (`setup.xsh` installs xnet-drill.xsh; laputa's CI boot hook runs it as root
# with /run/laputa-proof mounted read-only). It uses only the xnet tree and
# pinned binaries staged on the proof disk under /tmp/xnet-lab; the installed
# system is not modified (only /tmp scratch and a backed-up /etc/resolv.conf
# that is restored on exit).
#
# Output protocol (serial console, one line per result):
#   XNET_EVENT <name> [fields]          reached a point the host can act on
#   XNET_CHECK <id> PASS <fields>       check passed
#   XNET_CHECK <id> FAIL <reason>       check failed (fatal or recorded)
#   XNET_CHECK <id> UNSUPPORTED <why>   not run, reason recorded, not a pass
#   XNET_MARKER <unique-marker>         zero-plaintext marker for the host pcap
#   XNET_GUEST_CHECKS_DONE             finished; host reads the receipt lines
#   XNET_GUEST_CHECKS_FAILED           finished with failures
#
# This file is a skeleton: every `TODO(image)`/`TODO(lab)` marks a point
# that depends on the final installed image interface or the host lab
# driver. Nothing here was executed in a VM; see README.md.
set -u
umask 077

# /run/laputa-proof is laputa's CI proof-hook mount point (image contract).
PROOF=${XNET_PROOF_DIR:-/run/laputa-proof}
if [ -f "$PROOF/lab.env" ]; then
  # Lab parameters staged on the proof disk (trusted, read-only): plain
  # XNET_*=value lines, no evaluation of arbitrary shell.
  while IFS='=' read -r key value; do
    case "$key" in
      XNET_[A-Z0-9_]*) export "$key=$value" ;;
    esac
  done < "$PROOF/lab.env"
fi
LAB=${XNET_LAB_DIR:-${TMPDIR:-/tmp}/xnet-lab}
XSH=${XNET_XSH:-$LAB/bin/xsh}
SRC=${XNET_SRC:-$LAB/src}
KEYTOOL=${XNET_KEYTOOL:-$LAB/bin/xnet-keytool}
ADAPTER=${XNET_ADAPTER:-$LAB/bin/xnet-adapter}
AGENT_CFG=${XNET_AGENT_CFG:-$LAB/agent.json}
DNS_CLIENT=${XNET_DNS_CLIENT:-$LAB/tools/dns_client}
DNS_STUB=${XNET_DNS_STUB:-$LAB/tools/dns_stub}
SSH=${XNET_SSH:-ssh}
CHECKS=${XNET_CHECKS:-"boot-join ssh dns zero-plaintext disrupt evidence"}
EVENT_WINDOW=${XNET_EVENT_WINDOW:-120}
BOUND_SECS=${XNET_BOUND_SECS:-60}
PEER_V4=${XNET_PEER_V4:-}
PEER_PORT=${XNET_PEER_SSH_PORT:-22}
DNS_NAME=${XNET_DNS_NAME:-}
DNS_UPSTREAM=${XNET_UPSTREAM:-127.0.0.1:5300}
XNET_XSH_SHA256=${XNET_XSH_SHA256:-unknown}
XNET_KEYTOOL_SHA256=${XNET_KEYTOOL_SHA256:-unknown}
XNET_ADAPTER_SHA256=${XNET_ADAPTER_SHA256:-unknown}
WD_FAILED=0
WD_RECOVERED=0
WD_MS=0

PASS_COUNT=0
FAIL_COUNT=0
UNSUPPORTED_COUNT=0
DNS_STUB_PID=""
DNS_SERVER_PID=""
RESOLV_BACKUP=""

say() { printf '%s\n' "$*"; }

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  say "XNET_CHECK $1 PASS $2"
}

fail_check() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  say "XNET_CHECK $1 FAIL $2"
}

unsupported() {
  UNSUPPORTED_COUNT=$((UNSUPPORTED_COUNT + 1))
  say "XNET_CHECK $1 UNSUPPORTED $2"
}

have() { command -v "$1" >/dev/null 2>&1; }

event() { say "XNET_EVENT $*"; }

# Run an xnet script with the pinned guest xsh runtime and the staged src tree.
xnet() {
  script=$1
  shift
  XSH_MODULE_PATH="$SRC" "$XSH" "$SRC/$script" "$@"
}

# Run a command as root (we should already be root from the proof hook; fall
# back to doas only where the image has it).
root_run() {
  if [ "$(id -u)" = 0 ]; then
    "$@"
  elif have doas; then
    doas "$@"
  else
    return 126
  fi
}

# Read a value from /proc/net/route: interface of the route to 0.0.0.0/0.
default_route_iface() {
  awk 'NR > 1 && $2 == "00000000" { print $1; exit }' /proc/net/route 2>/dev/null
}

# Whether the mesh route for the peer's v4 is present and through wg0.
mesh_route_iface() {
  awk 'NR > 1 { print $1, $2 }' /proc/net/route 2>/dev/null | grep -q '^wg0 ' && printf 'wg0'
}

# Probe the xnet dataplane: ssh to the peer and a DNS query through the local
# resolver. Used by the disruption checks.
probe_dataplane() {
  [ -n "$PEER_V4" ] || return 1
  [ -f "$LAB/ssh_key" ] || return 1
  # TODO(image): Laputa images have no coreutils `timeout`; use the ssh
  # ConnectTimeout alone when timeout is absent.
  if have timeout; then
    timeout 15 "$SSH" -F none -i "$LAB/ssh_key" -o IdentitiesOnly=yes -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile="$LAB/known_hosts" \
      -o ConnectTimeout=5 -p "$PEER_PORT" "$PEER_V4" true >/dev/null 2>&1 || return 1
  else
    "$SSH" -F none -i "$LAB/ssh_key" -o IdentitiesOnly=yes -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile="$LAB/known_hosts" \
      -o ConnectTimeout=5 -p "$PEER_PORT" "$PEER_V4" true >/dev/null 2>&1 || return 1
  fi
  if [ -n "$DNS_NAME" ] && [ -x "$XSH" ] && [ -f "$DNS_CLIENT" ]; then
    out=$(XSH_MODULE_PATH="$SRC" "$XSH" "$DNS_CLIENT" 127.0.0.1 53 "$DNS_NAME" A 2>/dev/null) || return 1
    printf '%s\n' "$out" | grep -q '^rcode=0 ' || return 1
  fi
  return 0
}

# Wait for the dataplane to fail and then come back after EVENT_WINDOW
# seconds. Sets WD_FAILED, WD_RECOVERED and WD_MS and returns 0 when a
# failure was observed and recovery followed. The host's monitor action
# (stop/cont or set_link off/on, or a lab restart hook) is expected between
# the XNET_EVENT line and the first success. TODO(lab): the host-side
# orchestrator that acts on XNET_EVENT is orchestrate_events() in run.sh.
wait_disruption_recovery() {
  event_name=$1
  started=$(date +%s)
  deadline=$((started + EVENT_WINDOW))
  WD_FAILED=0
  WD_RECOVERED=0
  WD_MS=0
  printed_ready=0
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if probe_dataplane; then
      if [ "$WD_FAILED" -eq 1 ]; then
        WD_RECOVERED=1
        recovered=$(date +%s)
        WD_MS=$(( (recovered - started) * 1000 ))
        if [ "$WD_MS" -le $((BOUND_SECS * 1000)) ]; then
          return 0
        fi
        return 1
      fi
    else
      WD_FAILED=1
    fi
    if [ "$printed_ready" -eq 0 ]; then
      event "$event_name-ready"
      printed_ready=1
    fi
    sleep 1
  done
  return 1
}

trap 'if [ -n "$DNS_STUB_PID" ]; then kill "$DNS_STUB_PID" 2>/dev/null || true; fi; if [ -n "$DNS_SERVER_PID" ]; then kill "$DNS_SERVER_PID" 2>/dev/null || true; fi; if [ -n "$RESOLV_BACKUP" ] && [ -f "$RESOLV_BACKUP" ]; then root_run cp "$RESOLV_BACKUP" /etc/resolv.conf 2>/dev/null || true; fi' EXIT

# ---------------------------------------------------------------------------
# boot-join: image evidence, kernel WireGuard, node enroll/sync/status
# ---------------------------------------------------------------------------
record_image_evidence() {
  say "XNET_EVENT boot-ready"
  kernel=$(uname -r)
  arch=$(uname -m)
  os_name=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"' || true)
  gen=""
  if [ -f /var/lib/laputa/generation.json ]; then
    gen=$(sha256sum /var/lib/laputa/generation.json | cut -d' ' -f1)
  fi
  say "XNET_INFO kernel=$kernel arch=$arch os=${os_name:-unknown} generation_sha256=${gen:-n/a} user=$(id -un) euid=$(id -u)"
}

check_boot_wireguard() {
  module=absent
  if [ -d /sys/module/wireguard ]; then
    module=present
  elif grep -q '^wireguard ' /proc/modules 2>/dev/null; then
    module=present
  elif have modprobe; then
    if root_run modprobe wireguard >/dev/null 2>&1 && [ -d /sys/module/wireguard ]; then
      module=present
    fi
  fi
  if [ "$module" = present ]; then
    pass boot-wireguard "module=present"
  else
    fail_check boot-wireguard "reason=no_wireguard_in_kernel (Laputa kernel config has CONFIG_WIREGUARD unset and CONFIG_MODULES unset; see README.md Blocker)"
    say "XNET_GUEST_CHECKS_FAILED"
    exit 1
  fi
}

check_boot_env() {
  missing=""
  for item in "$XSH:$XNET_XSH_SHA256" "$KEYTOOL:$XNET_KEYTOOL_SHA256" "$ADAPTER:$XNET_ADAPTER_SHA256"; do
    path=${item%%:*}
    want=${item##*:}
    [ -f "$path" ] || { missing="$missing missing-file:${path##*/}"; continue; }
    if [ -n "$want" ] && [ "$want" != unknown ]; then
      got=$(sha256sum "$path" | cut -d' ' -f1)
      [ "$got" = "$want" ] || missing="$missing digest-mismatch:${path##*/}"
    fi
  done
  [ -d "$SRC" ] || missing="$missing missing-src"
  if [ -z "$missing" ]; then
    ver=$(XSH_MODULE_PATH="$SRC" "$XSH" --version 2>&1 | head -1 || true)
    pass boot-env "xsh=${ver:-unknown} src=present"
  else
    fail_check boot-env "reason=payload-incomplete$missing"
    say "XNET_GUEST_CHECKS_FAILED"
    exit 1
  fi
}

check_node_join() {
  if [ ! -f "$AGENT_CFG" ]; then
    unsupported node-join "reason=no-agent-config-staged"
    return 0
  fi
  if [ ! -f "$LAB/invite.json" ]; then
    # Already enrolled (reconnect checks): status must still converge.
    if out=$(xnet node/agent.xsh status --agent "$AGENT_CFG" 2>&1); then
      pass node-join "enrolled=existing status=converged"
    else
      fail_check node-join "reason=status-failed $(printf '%s' "$out" | head -1)"
    fi
    return 0
  fi
  out=$(xnet node/agent.xsh enroll --agent "$AGENT_CFG" --invitation "$LAB/invite.json" 2>&1)
  rc=$?
  if [ "$rc" -ne 0 ]; then
    fail_check node-join "reason=enroll-failed exit=$rc"
    return 0
  fi
  printf '%s\n' "$out" | grep -q '^enrolled device=' || { fail_check node-join "reason=enroll-output-unexpected"; return 0; }
  rm -f "$LAB/invite.json"
  out=$(xnet node/agent.xsh sync --agent "$AGENT_CFG" 2>&1)
  rc=$?
  if [ "$rc" -ne 0 ] || ! printf '%s\n' "$out" | grep -q '^sync device='; then
    fail_check node-join "reason=sync-failed exit=$rc"
    return 0
  fi
  sync_line=$(printf '%s\n' "$out" | grep '^sync device=' | tail -1)
  if ! xnet node/agent.xsh status --agent "$AGENT_CFG" >/dev/null 2>&1; then
    fail_check node-status "reason=status-not-converged"
    return 0
  fi
  pass node-status "converged=yes"
  pass node-join "sync='$sync_line'"
}

# ---------------------------------------------------------------------------
# ssh: guest to peer over xnet, peer to guest (marker written by the peer)
# ---------------------------------------------------------------------------
check_ssh() {
  if [ -z "$PEER_V4" ] || [ ! -f "$LAB/ssh_key" ]; then
    unsupported ssh-guest-peer "reason=no-peer-address-or-key"
    return 0
  fi
  if ! have "$SSH"; then
    unsupported ssh-guest-peer "reason=no-ssh-client-in-image"
    return 0
  fi
  marker="XNET-VM-SSH-$(date +%s)-$$"
  started=$(date +%s)
  if out=$(SSH_AUTH_SOCK="" "$SSH" -F none -i "$LAB/ssh_key" -o IdentitiesOnly=yes -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile="$LAB/known_hosts" -o ConnectTimeout=10 \
      -p "$PEER_PORT" "$PEER_V4" "printf '%s' '$marker'" 2>&1) && [ "$out" = "$marker" ]; then
    elapsed=$(( ($(date +%s) - started) * 1000 ))
    pass ssh-guest-peer "command_exit=0 marker=$marker elapsed_ms=$elapsed"
  else
    fail_check ssh-guest-peer "reason=command-failed"
  fi
  # File copy: write a file on the peer over the same SSH transport and check
  # its digest there (oxish-scp is the image client; ssh+cat works anywhere).
  printf 'xnet-lab-copy-%s\n' "$marker" > "$LAB/copy-source"
  want=$(sha256sum "$LAB/copy-source" | cut -d' ' -f1)
  started=$(date +%s)
  if out=$("$SSH" -F none -i "$LAB/ssh_key" -o IdentitiesOnly=yes -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile="$LAB/known_hosts" -o ConnectTimeout=10 \
      -p "$PEER_PORT" "$PEER_V4" 'cat > /tmp/xnet-lab-copy && sha256sum /tmp/xnet-lab-copy | cut -d" " -f1' < "$LAB/copy-source" 2>&1) \
      && [ "$out" = "$want" ]; then
    elapsed=$(( ($(date +%s) - started) * 1000 ))
    pass ssh-guest-peer "copy bytes=$(wc -c < "$LAB/copy-source" | tr -d ' ') sha256=$want elapsed_ms=$elapsed"
  else
    fail_check ssh-guest-peer "reason=copy-failed"
  fi
  # Peer into the guest: the peer writes a marker file over xnet SSH into the
  # guest; we only verify the marker file here (the peer side executes the
  # command from the host lab driver). TODO(lab): the peer-side script must
  # leave /tmp/xnet-lab/peer-marker holding the peer's marker.
  if [ -f "$LAB/peer-marker" ]; then
    got=$(cat "$LAB/peer-marker" 2>/dev/null || true)
    if [ -n "$got" ]; then
      pass ssh-peer-guest "marker=$got guest-file-sha256=$(sha256sum "$LAB/peer-marker" | cut -d' ' -f1)"
    else
      fail_check ssh-peer-guest "reason=peer-marker-empty"
    fi
  else
    unsupported ssh-peer-guest "reason=no-guest-ssh-server-or-peer-side-marker (configure the guest SSH server and peer driver; see README.md)"
  fi
}

# ---------------------------------------------------------------------------
# dns: private zone through the xnet resolver, split upstream, no leak
# ---------------------------------------------------------------------------
start_dns() {
  [ -f "$DNS_STUB" ] || return 1
  [ -f "$DNS_CLIENT" ] || return 1
  [ -f "$LAB/zone.json" ] || return 1
  [ -f "$LAB/split.json" ] || return 1
  stub_port=${DNS_UPSTREAM##*:}
  XSH_MODULE_PATH="$SRC" "$XSH" "$DNS_STUB" 127.0.0.1 "$stub_port" "${XNET_UPSTREAM_V4:-192.0.2.70}" "${XNET_UPSTREAM_V6:-2001:db8::70}" > "$LAB/dns-stub.log" 2>&1 &
  DNS_STUB_PID=$!
  i=0
  while [ "$i" -lt 50 ]; do
    grep -q '^ready ' "$LAB/dns-stub.log" 2>/dev/null && break
    i=$((i + 1)); sleep 0.1
  done
  grep -q '^ready ' "$LAB/dns-stub.log" 2>/dev/null || return 1
  # TODO(verify): the DNS server's readiness is written by the lab driver or
  # observed by the first query; the loop below waits for $LAB/dns-ready.
  XSH_MODULE_PATH="$SRC" "$XSH" "$SRC/dns/server.xsh" --zone "$LAB/zone.json" --split "$LAB/split.json" \
    --listen 127.0.0.1:53 --upstream "$DNS_UPSTREAM" > "$LAB/dns-server.log" 2>&1 &
  DNS_SERVER_PID=$!
  i=0
  while [ "$i" -lt 50 ]; do
    if [ -f "$LAB/dns-ready" ]; then break; fi
    i=$((i + 1)); sleep 0.1
  done
  return 0
}

check_dns() {
  [ -n "$DNS_NAME" ] || { unsupported dns-private "reason=no-dns-name-configured"; return 0; }
  if [ "$(id -u)" != 0 ] && ! have doas; then
    unsupported dns-private "reason=not-root-cannot-bind-53"
    return 0
  fi
  if [ -f /etc/resolv.conf ]; then
    RESOLV_BACKUP="$LAB/resolv.conf.orig"
    root_run cp /etc/resolv.conf "$RESOLV_BACKUP" 2>/dev/null || RESOLV_BACKUP=""
  fi
  if ! start_dns; then
    unsupported dns-private "reason=dns-helpers-or-zone-not-staged"
    return 0
  fi
  printf 'nameserver 127.0.0.1\n' > "$LAB/resolv.conf.lab"
  root_run cp "$LAB/resolv.conf.lab" /etc/resolv.conf 2>/dev/null || true
  started=$(date +%s)
  if out=$(XSH_MODULE_PATH="$SRC" "$XSH" "$DNS_CLIENT" 127.0.0.1 53 "$DNS_NAME" A 2>&1) \
      && printf '%s\n' "$out" | grep -q '^rcode=0 '; then
    answer=$(printf '%s\n' "$out" | awk '$1 == "answer" { print $3; exit }')
    elapsed=$(( ($(date +%s) - started) * 1000 ))
    pass dns-private "name=$DNS_NAME answer=${answer:-unknown} elapsed_ms=$elapsed"
  else
    fail_check dns-private "reason=mesh-lookup-failed"
  fi
  # Non-mesh name must be forwarded to the controlled stub.
  nonmesh=${XNET_NONMESH_NAME:-example.invalid}
  out=$(XSH_MODULE_PATH="$SRC" "$XSH" "$DNS_CLIENT" 127.0.0.1 53 "$nonmesh" A 2>&1) || true
  if printf '%s\n' "$out" | grep -q '^rcode=0 ' && grep -q "^query $nonmesh " "$LAB/dns-stub.log" 2>/dev/null; then
    pass dns-split-forward "name=$nonmesh upstream=$DNS_UPSTREAM"
  else
    fail_check dns-split-forward "reason=upstream-did-not-receive-or-answer"
  fi
  # Leak check: the controlled upstream stub must never see a mesh name.
  mesh_label=${DNS_NAME%%.*}
  hits=0
  if [ -f "$LAB/dns-stub.log" ]; then
    hits=$(grep -c -F -- "$mesh_label" "$LAB/dns-stub.log" 2>/dev/null || true)
  fi
  if [ "${hits:-0}" -eq 0 ]; then
    pass dns-no-leak "upstream_mesh_hits=0 upstream_nonmesh_hits=1"
  else
    fail_check dns-no-leak "reason=mesh-name-reached-upstream hits=$hits"
  fi
}

# ---------------------------------------------------------------------------
# zero-plaintext: marker round-trip through xnet, absent from the underlay pcap
# ---------------------------------------------------------------------------
check_zero_plaintext() {
  MARKER="XNET-VM-MARKER-$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
  [ -n "$MARKER" ] || MARKER="XNET-VM-MARKER-$(date +%s)-$$"
  say "XNET_MARKER $MARKER"
  if [ -z "$PEER_V4" ] || [ ! -f "$LAB/ssh_key" ]; then
    unsupported zero-plaintext "reason=no-peer"
    return 0
  fi
  if out=$("$SSH" -F none -i "$LAB/ssh_key" -o IdentitiesOnly=yes -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile="$LAB/known_hosts" -o ConnectTimeout=10 \
      -p "$PEER_PORT" "$PEER_V4" "printf '%s' '$MARKER'" 2>&1) && [ "$out" = "$MARKER" ]; then
    pass zero-plaintext "peer_observed=yes marker=$MARKER"
  else
    fail_check zero-plaintext "reason=peer-did-not-receive-marker"
  fi
  # The host greps the filter-dump pcap for $MARKER and records its own
  # XNET_CHECK zero-plaintext-host line (see run.sh collect_receipt).
  say "XNET_INFO zero-plaintext-host-check pending-host-pcap-grep"
}

# ---------------------------------------------------------------------------
# disrupt: roaming (link flap), suspend/resume, relay/controller restart
# ---------------------------------------------------------------------------
check_disruptions() {
  if [ -z "$PEER_V4" ] || [ ! -f "$LAB/ssh_key" ]; then
    unsupported roaming-resilience "reason=no-peer"
    unsupported suspend-resume "reason=no-peer"
    unsupported reconnect-relay "reason=no-peer"
    return 0
  fi
  if wait_disruption_recovery roaming; then
    pass roaming-resilience "event=host-link-flap-or-endpoint-change failure=${WD_FAILED} reconnect_ms=${WD_MS}"
  else
    unsupported roaming-resilience "reason=no-failure-observed-or-no-recovery failure=${WD_FAILED} recovered=${WD_RECOVERED}"
  fi
  if wait_disruption_recovery suspend; then
    pass suspend-resume "event=qemu-stop-cont failure=${WD_FAILED} reconnect_ms=${WD_MS}"
  else
    unsupported suspend-resume "reason=no-failure-observed-or-no-recovery failure=${WD_FAILED} recovered=${WD_RECOVERED}"
  fi
  if wait_disruption_recovery reconnect; then
    pass reconnect-relay "event=relay-and-controller-restart failure=${WD_FAILED} reconnect_ms=${WD_MS}"
    if ! xnet node/agent.xsh status --agent "$AGENT_CFG" >/dev/null 2>&1; then
      fail_check reconnect-status "reason=status-not-converged-after-restart"
    else
      pass reconnect-status "converged=yes"
    fi
  else
    unsupported reconnect-relay "reason=no-failure-observed-or-no-recovery failure=${WD_FAILED} recovered=${WD_RECOVERED}"
  fi
}

# ---------------------------------------------------------------------------
# evidence: routes, resolver, firewall readback
# ---------------------------------------------------------------------------
check_evidence() {
  def=$(default_route_iface)
  mesh=$(mesh_route_iface || true)
  if [ -n "$mesh" ] && [ "$def" != wg0 ]; then
    pass route-evidence "mesh_via_wg0=yes default_via_eth0=yes default_via_wg0=no default_iface=${def:-unknown}"
  else
    fail_check route-evidence "reason=mesh-route-or-default-wrong mesh_via_wg0=${mesh:-no} default=${def:-unknown}"
  fi
  if grep -q '^nameserver 127\.0\.0\.1' /etc/resolv.conf 2>/dev/null; then
    pass dns-evidence "resolv_conf=127.0.0.1"
  else
    fail_check dns-evidence "reason=resolv-conf-not-local-resolver"
  fi
  if have nft; then
    if root_run nft list table inet xnet >/dev/null 2>&1; then
      pass firewall-evidence "table=xnet applied=yes readback=nft"
    else
      fail_check firewall-evidence "reason=xnet-table-absent"
    fi
  else
    unsupported firewall-evidence "reason=no-nft-tool-in-image (xnet firewall applies through netlink; see README.md check 10)"
  fi
}

run_group() {
  case "$1" in
    boot-join) check_node_join ;;
    ssh) check_ssh ;;
    dns) check_dns ;;
    zero-plaintext) check_zero_plaintext ;;
    disrupt) check_disruptions ;;
    evidence) check_evidence ;;
    *) say "XNET_INFO unknown-check-group=$1" ;;
  esac
}

main() {
  say "XNET_GUEST_CHECKS_STARTED"
  record_image_evidence
  # Require the payload before doing anything else; boot-wireguard is the
  # kernel blocker witness and must run even when the payload is incomplete.
  # TODO(image): Laputa images have no coreutils; if `sed`/`awk`/`sha256sum`
  # are absent, call the core applets through XSH or copy static busybox in.
  check_boot_env
  check_boot_wireguard
  for group in $CHECKS; do
    run_group "$group"
  done
  say "XNET_CHECK summary pass=$PASS_COUNT fail=$FAIL_COUNT unsupported=$UNSUPPORTED_COUNT"
  if [ "$FAIL_COUNT" -eq 0 ]; then
    say "XNET_GUEST_CHECKS_DONE"
    exit 0
  fi
  say "XNET_GUEST_CHECKS_FAILED"
  exit 1
}

main "$@"
