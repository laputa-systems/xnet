#!/bin/sh
# Runs inside the throwaway Alpine container (mounted at /n1); writes N1
# receipts under $N1_OUT. Dev-only: uses ip, wg and other pinned tools.
set -eu
N1=${N1:-/n1}
OUT=${N1_OUT:-$N1/out}
N1_SOURCE_COMMIT=${N1_SOURCE_COMMIT:-unknown}
SECTIONS=${SECTIONS:-two-peers applications stock-wireguard}
export N1 OUT N1_SOURCE_COMMIT
export XSH="$N1/bin/xsh"
export XSHT="$N1/bin/xsht"
export XSH_MODULE_PATH="$N1/src"
export WORK=/run/n1
export PATH="$N1/bin:$PATH"
mkdir -p "$OUT" "$N1/bin"

. "$N1/tests/netns/lib.sh"

PIDS=""
VETH_COUNTER=0
NETNS_LIST=""
ADAPTER_SHA1=""
ADAPTER_SHA2=""
ECHO_SHA=""

cleanup_adapters() {
  pids=$(grep -l '[x]net-adapter' /proc/[0-9]*/cmdline 2>/dev/null | sed 's#^/proc/##; s#/cmdline$##' || true)
  [ -n "$pids" ] || return 0
  for pid in $pids; do kill "$pid" 2>/dev/null || true; done
  sleep 0.1
  for pid in $pids; do kill -9 "$pid" 2>/dev/null || true; done
}

cleanup_all() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  sleep 0.1
  for p in $PIDS; do kill -9 "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  PIDS=""
  cleanup_adapters
  for ns in a b c; do ip netns del "$ns" 2>/dev/null || true; done
  NETNS_LIST=""
  VETH_COUNTER=0
  rm -rf /run/n1 /run/xnet 2>/dev/null || true
}
trap cleanup_all EXIT

show() {
  printf '+'
  for word in "$@"; do printf ' %s' "$word"; done
  printf '\n'
  "$@"
}

wait_file() {
  file=$1
  ticks=${2:-50}
  i=0
  while [ "$i" -lt "$ticks" ]; do
    [ -e "$file" ] && return 0
    i=$((i + 1))
    sleep 0.1
  done
  fail "timeout waiting for $file"
}

wait_grep() {
  file=$1
  pattern=$2
  ticks=${3:-80}
  i=0
  while [ "$i" -lt "$ticks" ]; do
    if grep -q -- "$pattern" "$file" 2>/dev/null; then return 0; fi
    i=$((i + 1))
    sleep 0.1
  done
  cat "$file" >&2 2>/dev/null || true
  fail "timeout waiting for $pattern in $file"
}

start_bg() {
  name=$1
  shift
  printf '+ (background) %s\n' "$*"
  "$@" >"$WORK/$name.log" 2>&1 &
  PIDS="$PIDS $!"
}

gen_keypair() {
  name=$1
  (umask 077; wg genkey >"$WORK/keys/$name.key")
  chmod 600 "$WORK/keys/$name.key"
  (umask 077; wg pubkey <"$WORK/keys/$name.key" >"$WORK/keys/$name.pub")
  chmod 600 "$WORK/keys/$name.pub"
}

write_config_redacted() {
  printf '+ sed (private_key redacted) %s\n' "$1"
  sed 's/"private_key": "[^"]*"/"private_key": "<redacted>"/' "$1"
}

node_cli() {
  ns=$1
  shift
  printf '+ ip netns exec %s %s %s' "$ns" "$XSH" "$N1/src/node/node.xsh"
  for word in "$@"; do printf ' %s' "$word"; done
  printf '\n'
  ip netns exec "$ns" "$XSH" "$N1/src/node/node.xsh" "$@"
}

check_handshake() {
  ns=$1
  hs=$(ip netns exec "$ns" wg show wg0 latest-handshakes | awk 'NR==1 {print $2}')
  [ -n "$hs" ] || fail "no handshake row in $ns"
  [ "$hs" != "0" ] || fail "zero handshake timestamp in $ns"
  printf '%s\n' "$hs"
}

check_counter_positive() {
  file=$1
  key=$2
  value=$(awk -F= -v k="$key" '$1 == k {print $2}' "$file")
  [ -n "$value" ] || fail "missing counter $key in $file"
  [ "$value" -gt 0 ] || fail "counter $key is not positive in $file"
  printf '%s=%s\n' "$key" "$value"
}

refresh_adapter_state() {
  node_state_file=$1
  pid=$(sed -n 's/.*"pid": \([0-9][0-9]*\).*/\1/p' "$node_state_file" | head -1)
  [ -n "$pid" ] || fail "no adapter pid in $node_state_file"
  printf '+ kill -HUP %s (adapter state refresh for %s)\n' "$pid" "$node_state_file"
  kill -HUP "$pid"
  sleep 0.2
}

adapter_pids_for_state() {
  target=$1
  for d in /proc/[0-9]*; do
    [ -d "$d" ] || continue
    if tr '\0' ' ' < "$d/cmdline" 2>/dev/null | grep -F -q -- "$target"; then
      printf '%s\n' "${d#/proc/}"
    fi
  done
}

assert_no_adapter() {
  if grep -l '[x]net-adapter' /proc/[0-9]*/cmdline >/dev/null 2>&1; then
    fail "an xnet-adapter process is still running"
  fi
}

print_env() {
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "source_commit=$N1_SOURCE_COMMIT"
  echo "image=alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
  echo "kernel=$(uname -s) $(uname -r) $(uname -m)"
  echo "nproc=$(nproc)"
  echo "xsh_sha256=$(sha256sum "$XSH" | cut -d' ' -f1)"
  echo "xsht_sha256=$(sha256sum "$XSHT" | cut -d' ' -f1)"
  echo "xsh_version=$("$XSH" -V 2>&1)"
  echo "xsh_module_path=/n1/src"
  echo "adapter_build_flags=cc -O2 -Wall -Wextra -static"
  echo "adapter_sha256_build1=$ADAPTER_SHA1"
  echo "adapter_sha256_build2=$ADAPTER_SHA2"
  if [ "$ADAPTER_SHA1" = "$ADAPTER_SHA2" ]; then
    echo "adapter_reproducible=true"
  else
    echo "adapter_reproducible=false"
  fi
  echo "echo_helper_build_flags=cc -O2 -Wall -Wextra -static"
  echo "echo_helper_sha256=$ECHO_SHA"
  echo "--- packages ---"
  apk info -v | grep -E '^(alpine-baselayout|iproute2|wireguard-tools|tcpdump|openssh|openssh-.*|curl|busybox|busybox-extras|busybox-binsh|gcc|musl-dev)-' | sort
  echo "--- tool versions ---"
  echo "ip=$(ip -V 2>&1)"
  echo "wg=$(wg --version 2>&1 | head -1)"
  echo "sshd=$(sshd -V 2>&1 | head -1)"
  echo "ssh=$(ssh -V 2>&1 | head -1)"
  echo "curl=$(curl --version 2>&1 | head -1)"
  echo "busybox=$(busybox 2>&1 | head -1)"
  echo "httpd=$(httpd --help 2>&1 | head -1)"
  echo "tcpdump=$(tcpdump --version 2>&1 | head -1)"
  echo "gcc=$(gcc --version 2>&1 | head -1)"
  echo "ping6=$(command -v ping6 || true)"
}

build_tools() {
  mkdir -p "$N1/bin"
  printf '== building xnet-adapter twice and echo helper ==\n'
  printf '+ sh /n1/native/adapter/build.sh /n1/bin/xnet-adapter-a\n'
  sh "$N1/native/adapter/build.sh" "$N1/bin/xnet-adapter-a"
  printf '+ sh /n1/native/adapter/build.sh /n1/bin/xnet-adapter-b\n'
  sh "$N1/native/adapter/build.sh" "$N1/bin/xnet-adapter-b"
  cp "$N1/bin/xnet-adapter-a" "$N1/bin/xnet-adapter"
  chmod 755 "$N1/bin/xnet-adapter"
  ADAPTER_SHA1=$(sha256sum "$N1/bin/xnet-adapter-a" | cut -d' ' -f1)
  ADAPTER_SHA2=$(sha256sum "$N1/bin/xnet-adapter-b" | cut -d' ' -f1)
  echo "adapter_sha256_build1=$ADAPTER_SHA1"
  echo "adapter_sha256_build2=$ADAPTER_SHA2"
  [ "$ADAPTER_SHA1" = "$ADAPTER_SHA2" ] || fail "adapter build is not reproducible"
  echo "adapter_size_bytes=$(wc -c < "$N1/bin/xnet-adapter" | tr -d ' ')"
  printf '+ cc -O2 -Wall -Wextra -static -o /n1/bin/echo-helper /n1/dev/n1/tools/echo.c\n'
  cc -O2 -Wall -Wextra -static -o "$N1/bin/echo-helper" "$N1/dev/n1/tools/echo.c"
  chmod 755 "$N1/bin/echo-helper"
  ECHO_SHA=$(sha256sum "$N1/bin/echo-helper" | cut -d' ' -f1)
  echo "echo_helper_sha256=$ECHO_SHA"
}

topology_ab() {
  printf '+ ip netns add a; ip -n a link set lo up\n'
  ns_add a
  printf '+ ip netns add b; ip -n b link set lo up\n'
  ns_add b
  printf '+ ip link add vla1 type veth peer name vlb1; ip link set vla1 netns a; ip link set vlb1 netns b; ip -n a link set vla1 name eth0; ip -n b link set vlb1 name eth0\n'
  veth_pair a eth0 b eth0
  printf '+ ip -n a addr add 10.99.1.1/24 dev eth0\n'
  addr_add a 10.99.1.1/24 eth0
  printf '+ ip -n b addr add 10.99.1.2/24 dev eth0\n'
  addr_add b 10.99.1.2/24 eth0
  printf '+ ip -n a link set eth0 up\n'
  iface_up a eth0
  printf '+ ip -n b link set eth0 up\n'
  iface_up b eth0
}

write_ab_configs() {
  cat > "$WORK/a/config.json" <<EOF
{
  "device": "alpha",
  "interface": "wg0",
  "private_key": "$(cat "$WORK/keys/a.key")",
  "listen_port": 51820,
  "addresses": ["100.64.0.1/32", "fd00::1/128"],
  "routes": ["100.64.0.2/32", "fd00::2/128"],
  "peers": [
    {
      "device": "beta",
      "public_key": "$(cat "$WORK/keys/b.pub")",
      "allowed_ips": ["100.64.0.2/32", "fd00::2/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51831",
        "underlay_bind": "0.0.0.0:51822",
        "underlay_peer": "10.99.1.2:51822"
      }
    }
  ],
  "adapter_binary": "/n1/bin/xnet-adapter",
  "state_dir": "/run/xnet/a"
}
EOF
  cat > "$WORK/b/config.json" <<EOF
{
  "device": "beta",
  "interface": "wg0",
  "private_key": "$(cat "$WORK/keys/b.key")",
  "listen_port": 51820,
  "addresses": ["100.64.0.2/32", "fd00::2/128"],
  "routes": ["100.64.0.1/32", "fd00::1/128"],
  "peers": [
    {
      "device": "alpha",
      "public_key": "$(cat "$WORK/keys/a.pub")",
      "allowed_ips": ["100.64.0.1/32", "fd00::1/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51831",
        "underlay_bind": "0.0.0.0:51822",
        "underlay_peer": "10.99.1.1:51822"
      }
    }
  ],
  "adapter_binary": "/n1/bin/xnet-adapter",
  "state_dir": "/run/xnet/b"
}
EOF
  chmod 600 "$WORK/a/config.json" "$WORK/b/config.json"
  write_config_redacted "$WORK/a/config.json"
  write_config_redacted "$WORK/b/config.json"
}

start_echo_servers() {
  ns=$1
  host4=$2
  host6=$3
  start_bg echo4-v4 ip netns exec "$ns" "$N1/bin/echo-helper" server "$host4" 9000 9000
  wait_grep "$WORK/echo4-v4.log" READY 50
  cat "$WORK/echo4-v4.log"
  start_bg echo4-v6 ip netns exec "$ns" "$N1/bin/echo-helper" server "$host6" 9000 9000
  wait_grep "$WORK/echo4-v6.log" READY 50
  cat "$WORK/echo4-v6.log"
}

run_echo_marker() {
  ns=$1
  proto=$2
  host=$3
  marker=$4
  printf '+ ip netns exec %s %s client %s %s 9000 %s\n' "$ns" "$N1/bin/echo-helper" "$proto" "$host" "$marker"
  output=$(ip netns exec "$ns" "$N1/bin/echo-helper" client "$proto" "$host" 9000 "$marker")
  printf '%s\n' "$output"
  case "$output" in
    *"reply=$marker"*) ;;
    *) fail "echo marker did not round-trip over $proto $host" ;;
  esac
}

section_two_peers() {
  receipt="$OUT/n1-two-peers.txt"
  {
    print_env
    echo "===== N1-B-NETNS-001: static mesh two peers, IPv4 and IPv6 ====="
    cleanup_all
    mkdir -p "$WORK/keys" "$WORK/a" "$WORK/b" /run/xnet/a /run/xnet/b
    echo "--- underlay topology a <-> b (10.99.1.1/24 <-> 10.99.1.2/24) ---"
    topology_ab
    gen_keypair a
    gen_keypair b
    echo "public_key_alpha=$(cat "$WORK/keys/a.pub")"
    echo "public_key_beta=$(cat "$WORK/keys/b.pub")"
    echo "--- node configs (private keys redacted) ---"
    write_ab_configs
    echo "--- node up ---"
    node_cli a up --config "$WORK/a/config.json"
    node_cli b up --config "$WORK/b/config.json"
    echo "--- node status ---"
    node_cli a status --config "$WORK/a/config.json"
    node_cli b status --config "$WORK/b/config.json"
    pass "N1-B-NETNS-001 both nodes report converged interface/addresses/routes/peers/adapters"
    echo "--- node up idempotence on converged alpha ---"
    pid_before=$(sed -n 's/.*"pid": \([0-9][0-9]*\).*/\1/p' /run/xnet/a/node-alpha.json | head -1)
    node_cli a up --config "$WORK/a/config.json"
    pid_after=$(sed -n 's/.*"pid": \([0-9][0-9]*\).*/\1/p' /run/xnet/a/node-alpha.json | head -1)
    echo "adapter_pid_before=$pid_before adapter_pid_after=$pid_after"
    [ -n "$pid_before" ] && [ "$pid_before" = "$pid_after" ] || fail "up restarted the adapter on a converged node"
    node_cli a status --config "$WORK/a/config.json"
    pass "N1-B-NETNS-001 up is idempotent on a converged node (adapter pid preserved)"
    echo "--- kernel state after up ---"
    printf '+ ip -n a link show wg0\n'
    ip -n a link show wg0
    printf '+ ip -n a addr show wg0\n'
    ip -n a addr show wg0
    printf '+ ip -n a route show table main dev wg0\n'
    ip -n a route show table main dev wg0
    printf '+ ip -n b link show wg0\n'
    ip -n b link show wg0
    printf '+ ip -n b addr show wg0\n'
    ip -n b addr show wg0
    printf '+ ip -n b route show table main dev wg0\n'
    ip -n b route show table main dev wg0
    printf '+ ip -n a route show default\n'
    if ip -n a route show default | grep -q .; then fail "node a installed a default route"; fi
    echo "(no default route)"
    printf '+ cat /run/xnet/a/node-alpha.json\n'
    cat /run/xnet/a/node-alpha.json
    printf '+ cat /run/xnet/a/adapter-beta.state\n'
    cat /run/xnet/a/adapter-beta.state
    printf '+ cat /run/xnet/b/adapter-alpha.state\n'
    cat /run/xnet/b/adapter-alpha.state
    echo "--- ping over mesh ---"
    if show ip netns exec a ping -c 2 -W 2 100.64.0.2; then
      pass "N1-B-NETNS-001 IPv4 ping alpha -> beta (100.64.0.1 -> 100.64.0.2)"
    else
      fail "IPv4 ping alpha -> beta failed"
    fi
    if show ip netns exec a ping6 -c 2 -W 2 fd00::2; then
      pass "N1-B-NETNS-001 IPv6 ping alpha -> beta (fd00::1 -> fd00::2)"
    else
      fail "IPv6 ping alpha -> beta failed"
    fi
    if show ip netns exec b ping -c 2 -W 2 100.64.0.1; then
      pass "N1-B-NETNS-001 IPv4 ping beta -> alpha"
    else
      fail "IPv4 ping beta -> alpha failed"
    fi
    if show ip netns exec b ping6 -c 2 -W 2 fd00::1; then
      pass "N1-B-NETNS-001 IPv6 ping beta -> alpha"
    else
      fail "IPv6 ping beta -> alpha failed"
    fi
    echo "--- WireGuard peer and handshake state ---"
    printf '+ ip netns exec a wg show wg0\n'
    ip netns exec a wg show wg0
    printf '+ ip netns exec b wg show wg0\n'
    ip netns exec b wg show wg0
    hs_a=$(check_handshake a)
    hs_b=$(check_handshake b)
    echo "latest_handshake_alpha=$hs_a latest_handshake_beta=$hs_b"
    printf '+ ip netns exec a wg show wg0 latest-handshakes\n'
    ip netns exec a wg show wg0 latest-handshakes
    printf '+ ip netns exec b wg show wg0 latest-handshakes\n'
    ip netns exec b wg show wg0 latest-handshakes
    pass "N1-B-NETNS-001 kernel WireGuard handshake present on both peers"
    echo "--- UDP and TCP echo over mesh ---"
    start_echo_servers b 100.64.0.2 fd00::2
    run_echo_marker a udp 100.64.0.2 XNET-UDP-ECHO-V4-2f6a9c1d
    pass "N1-B-NETNS-001 UDP echo over mesh IPv4"
    run_echo_marker a udp fd00::2 XNET-UDP-ECHO-V6-2f6a9c1d
    pass "N1-B-NETNS-001 UDP echo over mesh IPv6"
    run_echo_marker a tcp 100.64.0.2 XNET-TCP-ECHO-V4-2f6a9c1d
    pass "N1-B-NETNS-001 TCP echo over mesh IPv4"
    run_echo_marker a tcp fd00::2 XNET-TCP-ECHO-V6-2f6a9c1d
    pass "N1-B-NETNS-001 TCP echo over mesh IPv6"
    refresh_adapter_state /run/xnet/a/node-alpha.json
    refresh_adapter_state /run/xnet/b/node-beta.json
    check_counter_positive /run/xnet/a/adapter-beta.state from_wg_pkts
    check_counter_positive /run/xnet/a/adapter-beta.state from_underlay_pkts
    check_counter_positive /run/xnet/b/adapter-alpha.state from_wg_pkts
    check_counter_positive /run/xnet/b/adapter-alpha.state from_underlay_pkts
    printf '+ cat /run/xnet/a/adapter-beta.state\n'
    cat /run/xnet/a/adapter-beta.state
    printf '+ cat /run/xnet/b/adapter-alpha.state\n'
    cat /run/xnet/b/adapter-alpha.state
    pass "N1-B-NETNS-001 adapter counters show bidirectional datagram forwarding"
    echo "--- teardown ---"
    node_cli a down --config "$WORK/a/config.json"
    node_cli b down --config "$WORK/b/config.json"
    if ip -n a link show wg0 >/dev/null 2>&1; then fail "wg0 still present in a after down"; fi
    node_cli a down --config "$WORK/a/config.json"
    pass "N1-B-NETNS-001 down tolerates already-absent interface and state"
    [ ! -e /run/xnet/a/adapter-beta.state ] || fail "adapter state file was not removed"
    assert_no_adapter
    if show ip netns exec a "$XSH" "$N1/src/node/node.xsh" status --config "$WORK/a/config.json" >/run/n1/status-after-down.txt 2>&1; then
      fail "status succeeded after down"
    else
      rc=$?
      cat /run/n1/status-after-down.txt
      echo "status_exit=$rc"
      [ "$rc" -ne 0 ] || fail "status exit code was zero after down"
    fi
    pass "N1-B-NETNS-001 down removed interface, adapters and state files; status fails after down"
    echo "--- config, binary and state path safety checks ---"
    printf '+ ls -ld /run/xnet/a /run/xnet/b (mode tightened to 0700 by up)\n'
    ls -ld /run/xnet/a /run/xnet/b
    cp "$WORK/a/config.json" "$WORK/a/config-group-readable.json"
    chmod 644 "$WORK/a/config-group-readable.json"
    printf '+ ip netns exec a %s %s up --config %s (mode 0644 config must be refused)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-group-readable.json"
    set +e
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config-group-readable.json" >"$WORK/unsafe-config.log" 2>&1
    unsafe_rc=$?
    set -e
    cat "$WORK/unsafe-config.log"
    [ "$unsafe_rc" -ne 0 ] || fail "group-readable config file was accepted"
    pass "N1-B-NETNS-001 group-accessible config file is refused (exit $unsafe_rc)"
    rm -f /run/xnet/a-link
    ln -s /run/xnet/a /run/xnet/a-link
    sed 's#/run/xnet/a#/run/xnet/a-link#' "$WORK/a/config.json" > "$WORK/a/config-symlink.json"
    chmod 600 "$WORK/a/config-symlink.json"
    printf '+ ip netns exec a %s %s up --config %s (symlinked state_dir must be refused)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-symlink.json"
    set +e
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config-symlink.json" >"$WORK/unsafe-dir.log" 2>&1
    symlink_rc=$?
    set -e
    cat "$WORK/unsafe-dir.log"
    [ "$symlink_rc" -ne 0 ] || fail "symlinked state_dir was accepted"
    pass "N1-B-NETNS-001 symlinked state_dir is refused (exit $symlink_rc)"
    cp /n1/bin/xnet-adapter "$WORK/adapter-group-writable"
    chmod 775 "$WORK/adapter-group-writable"
    sed "s#/n1/bin/xnet-adapter#$WORK/adapter-group-writable#" "$WORK/a/config.json" > "$WORK/a/config-binary.json"
    chmod 600 "$WORK/a/config-binary.json"
    printf '+ ip netns exec a %s %s up --config %s (group-writable adapter_binary must be refused)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-binary.json"
    set +e
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config-binary.json" >"$WORK/unsafe-binary.log" 2>&1
    binary_rc=$?
    set -e
    cat "$WORK/unsafe-binary.log"
    [ "$binary_rc" -ne 0 ] || fail "group-writable adapter_binary was accepted"
    pass "N1-B-NETNS-001 group-writable adapter_binary is refused (exit $binary_rc)"
    printf 'decoy\n' > /run/xnet/a/decoy.txt
    ln -s /run/xnet/a/decoy.txt /run/xnet/a/adapter-beta.state
    printf '+ ip netns exec a %s %s status --config %s (symlinked state file must be reported)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config.json"
    set +e
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" status --config "$WORK/a/config.json" >"$WORK/symlink-state-status.log" 2>&1
    status_rc=$?
    set -e
    cat "$WORK/symlink-state-status.log"
    [ "$status_rc" -ne 0 ] || fail "status accepted a symlinked adapter state file"
    grep -q 'not a regular file' "$WORK/symlink-state-status.log" || fail "status did not name the symlinked state file"
    printf '+ ip netns exec a %s %s down --config %s (must refuse to delete a symlinked state file)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config.json"
    set +e
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" down --config "$WORK/a/config.json" >"$WORK/symlink-state-down.log" 2>&1
    down_rc=$?
    set -e
    cat "$WORK/symlink-state-down.log"
    [ "$down_rc" -ne 0 ] || fail "down deleted a symlinked adapter state file"
    [ -L /run/xnet/a/adapter-beta.state ] || fail "down removed the symlinked state entry"
    [ -f /run/xnet/a/decoy.txt ] || fail "down removed the symlink target"
    pass "N1-B-NETNS-001 down refuses to delete a symlinked state file and leaves its target (exit $down_rc)"
    rm -f /run/xnet/a/adapter-beta.state /run/xnet/a-link
    echo "--- adapter lifecycle reconciliation ---"
    printf '+ ip netns exec a %s %s up --config %s\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config.json"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config.json"
    adapter_pid_one=$(adapter_pids_for_state "/run/xnet/a/adapter-beta.state" | head -1)
    echo "adapter_pid_initial=$adapter_pid_one"
    [ -n "$adapter_pid_one" ] || fail "initial adapter missing"
    sed -e 's#"wg_bind": "127.0.0.1:51831"#"wg_bind": "127.0.0.1:51832"#' \
      -e 's#"underlay_bind": "0.0.0.0:51822"#"underlay_bind": "0.0.0.0:51823"#' \
      "$WORK/a/config.json" > "$WORK/a/config-changed.json"
    chmod 600 "$WORK/a/config-changed.json"
    printf '+ ip netns exec a %s %s up --config %s (endpoint changed)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-changed.json"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config-changed.json"
    adapter_pid_two=$(adapter_pids_for_state "/run/xnet/a/adapter-beta.state" | head -1)
    echo "adapter_pid_after_endpoint_change=$adapter_pid_two"
    [ -n "$adapter_pid_two" ] || fail "changed adapter missing"
    [ "$adapter_pid_one" != "$adapter_pid_two" ] || fail "adapter was reused after its endpoints changed"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" status --config "$WORK/a/config-changed.json"
    pass "N1-B-NETNS-001 endpoint change stops the old adapter and converges with the new one"
    gen_keypair c
    cat > "$WORK/a/config-two-peers.json" <<EOF
{
  "device": "alpha",
  "interface": "wg0",
  "private_key": "$(cat "$WORK/keys/a.key")",
  "listen_port": 51820,
  "addresses": ["100.64.0.1/32", "fd00::1/128"],
  "routes": ["100.64.0.2/32", "fd00::2/128", "100.64.0.3/32", "fd00::3/128"],
  "peers": [
    {
      "device": "beta",
      "public_key": "$(cat "$WORK/keys/b.pub")",
      "allowed_ips": ["100.64.0.2/32", "fd00::2/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51831",
        "underlay_bind": "0.0.0.0:51822",
        "underlay_peer": "10.99.1.2:51822"
      }
    },
    {
      "device": "gamma",
      "public_key": "$(cat "$WORK/keys/c.pub")",
      "allowed_ips": ["100.64.0.3/32", "fd00::3/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51833",
        "underlay_bind": "0.0.0.0:51824",
        "underlay_peer": "10.99.1.3:51824"
      }
    }
  ],
  "adapter_binary": "/n1/bin/xnet-adapter",
  "state_dir": "/run/xnet/a"
}
EOF
    chmod 600 "$WORK/a/config-two-peers.json"
    printf '+ ip netns exec a %s %s up --config %s (two peers)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-two-peers.json"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config-two-peers.json"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" status --config "$WORK/a/config-two-peers.json"
    gamma_pid=$(adapter_pids_for_state "/run/xnet/a/adapter-gamma.state" | head -1)
    echo "gamma_adapter_pid=$gamma_pid"
    [ -n "$gamma_pid" ] || fail "gamma adapter missing after two-peer up"
    printf '+ ip netns exec a %s %s up --config %s (gamma peer removed)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-changed.json"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config-changed.json"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" status --config "$WORK/a/config-changed.json"
    [ -z "$(adapter_pids_for_state "/run/xnet/a/adapter-gamma.state")" ] || fail "removed peer adapter still running"
    [ ! -e /run/xnet/a/adapter-gamma.state ] || fail "removed peer adapter state file remains"
    pass "N1-B-NETNS-001 removed peer adapter is stopped and its derived state file removed"
    cat > "$WORK/fail-adapter" <<'EOF'
#!/bin/sh
case "$*" in
  *51833*) exit 3 ;;
esac
exec /n1/bin/xnet-adapter "$@"
EOF
    chmod 755 "$WORK/fail-adapter"
    cp "$WORK/a/config-two-peers.json" "$WORK/a/config-fail.json"
    sed -i -e "s#\"/n1/bin/xnet-adapter\"#\"$WORK/fail-adapter\"#" -e 's#/run/xnet/a#/run/xnet/fail#' "$WORK/a/config-fail.json"
    chmod 600 "$WORK/a/config-fail.json"
    printf '+ ip netns exec a %s %s up --config %s (second adapter fails)\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-fail.json"
    set +e
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" up --config "$WORK/a/config-fail.json" >"$WORK/partial-fail.log" 2>&1
    partial_rc=$?
    set -e
    cat "$WORK/partial-fail.log"
    [ "$partial_rc" -ne 0 ] || fail "up with a failing adapter unexpectedly succeeded"
    [ -z "$(adapter_pids_for_state "/run/xnet/fail")" ] || fail "adapter spawned by the failed up remains running"
    [ -z "$(find /run/xnet/fail -name 'adapter-*.state' 2>/dev/null)" ] || fail "state file left by the failed up"
    pass "N1-B-NETNS-001 partial up failure stops adapters spawned in this invocation (exit $partial_rc)"
    printf '+ ip netns exec a %s %s down --config %s\n' "$XSH" "$N1/src/node/node.xsh" "$WORK/a/config-changed.json"
    ip netns exec a "$XSH" "$N1/src/node/node.xsh" down --config "$WORK/a/config-changed.json"
    assert_no_adapter
    rm -rf /run/xnet/fail
    pass "N1-B-NETNS-001 COMPLETE"
    cleanup_all
  } > "$receipt" 2>&1
  chmod 644 "$receipt"
  cat "$receipt"
}

ssh_from_a() {
  target=$1
  shift
  printf '+ ip netns exec a ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=5 -p 2222 %s' "$WORK/keys/client_ed25519" "$target"
  for word in "$@"; do printf " '%s'" "$word"; done
  printf '\n'
  ip netns exec a ssh -i "$WORK/keys/client_ed25519" -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=5 -p 2222 "$target" "$@"
}

section_applications() {
  receipt="$OUT/n1-applications.txt"
  {
    print_env
    echo "===== N1-B-NETNS-002: SSH, HTTP, TCP and UDP applications over the mesh ====="
    cleanup_all
    mkdir -p "$WORK/keys" "$WORK/a" "$WORK/b" "$WORK/b/ssh" "$WORK/b/www" /run/xnet/a /run/xnet/b
    echo "--- underlay topology a <-> b ---"
    topology_ab
    gen_keypair a
    gen_keypair b
    echo "public_key_alpha=$(cat "$WORK/keys/a.pub")"
    echo "public_key_beta=$(cat "$WORK/keys/b.pub")"
    write_ab_configs
    node_cli a up --config "$WORK/a/config.json"
    node_cli b up --config "$WORK/b/config.json"
    node_cli a status --config "$WORK/a/config.json"
    node_cli b status --config "$WORK/b/config.json"
    if show ip netns exec a ping -c 2 -W 2 100.64.0.2; then
      pass "N1-B-NETNS-002 mesh IPv4 reachable before applications"
    else
      fail "mesh IPv4 warm ping failed"
    fi
    if show ip netns exec a ping6 -c 2 -W 2 fd00::2; then
      pass "N1-B-NETNS-002 mesh IPv6 reachable before applications"
    else
      fail "mesh IPv6 warm ping failed"
    fi
    echo "--- SSH server in b over mesh v4/v6 ---"
    ssh-keygen -q -t ed25519 -N "" -f "$WORK/b/ssh/ssh_host_ed25519_key"
    ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/client_ed25519"
    chmod 600 "$WORK/b/ssh/ssh_host_ed25519_key" "$WORK/keys/client_ed25519"
    cp "$WORK/keys/client_ed25519.pub" "$WORK/b/ssh/authorized_keys"
    chmod 600 "$WORK/b/ssh/authorized_keys"
    mkdir -p /run/sshd
    cat > "$WORK/b/ssh/sshd_config" <<EOF
Port 2222
ListenAddress 100.64.0.2
ListenAddress fd00::2
HostKey $WORK/b/ssh/ssh_host_ed25519_key
PidFile $WORK/b/ssh/sshd.pid
AuthorizedKeysFile $WORK/b/ssh/authorized_keys
PermitRootLogin yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
StrictModes no
UseDNS no
PrintMotd no
LogLevel VERBOSE
EOF
    start_bg sshd ip netns exec b /usr/sbin/sshd -D -e -f "$WORK/b/ssh/sshd_config"
    wait_grep "$WORK/sshd.log" "Server listening" 80
    cat "$WORK/sshd.log"
    if out=$(ssh_from_a root@100.64.0.2 'printf "XNET-SSH-REMOTE-V4-7c3e\n"'); then
      printf '%s\n' "$out"
      case "$out" in *XNET-SSH-REMOTE-V4-7c3e*) ;; *) fail "SSH v4 remote command marker missing";; esac
      pass "N1-B-NETNS-002 SSH v4 remote command from a to b"
    else
      fail "SSH v4 remote command failed"
    fi
    if out=$(ssh_from_a root@fd00::2 'printf "XNET-SSH-REMOTE-V6-7c3e\n"'); then
      printf '%s\n' "$out"
      case "$out" in *XNET-SSH-REMOTE-V6-7c3e*) ;; *) fail "SSH v6 remote command marker missing";; esac
      pass "N1-B-NETNS-002 SSH v6 remote command from a to b"
    else
      fail "SSH v6 remote command failed"
    fi
    printf 'XNET-SSH-FILE-MARKER-7c3e9a\n' > "$WORK/a/ssh-marker.txt"
    local_sha=$(sha256sum "$WORK/a/ssh-marker.txt" | cut -d' ' -f1)
    echo "local_marker_sha256=$local_sha"
    printf '+ ip netns exec a ssh ... -p 2222 root@100.64.0.2 '\''cat > /run/n1/b/received-v4.txt'\'' < %s/ssh-marker.txt\n' "$WORK/a"
    ip netns exec a ssh -i "$WORK/keys/client_ed25519" -o IdentitiesOnly=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=5 -p 2222 root@100.64.0.2 \
      "cat > $WORK/b/received-v4.txt" < "$WORK/a/ssh-marker.txt"
    printf '+ ip netns exec a ssh ... -p 2222 root@fd00::2 '\''cat > /run/n1/b/received-v6.txt'\'' < %s/ssh-marker.txt\n' "$WORK/a"
    ip netns exec a ssh -i "$WORK/keys/client_ed25519" -o IdentitiesOnly=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=5 -p 2222 root@fd00::2 \
      "cat > $WORK/b/received-v6.txt" < "$WORK/a/ssh-marker.txt"
    v4_sha=$(ip netns exec b sha256sum "$WORK/b/received-v4.txt" | cut -d' ' -f1)
    v6_sha=$(ip netns exec b sha256sum "$WORK/b/received-v6.txt" | cut -d' ' -f1)
    echo "received_v4_sha256=$v4_sha received_v6_sha256=$v6_sha"
    [ "$v4_sha" = "$local_sha" ] || fail "SSH v4 marker file transfer hash mismatch"
    [ "$v6_sha" = "$local_sha" ] || fail "SSH v6 marker file transfer hash mismatch"
    if out=$(ssh_from_a root@100.64.0.2 "cat $WORK/b/received-v4.txt"); then
      printf '%s\n' "$out"
      case "$out" in *XNET-SSH-FILE-MARKER-7c3e9a*) ;; *) fail "SSH v4 received file content mismatch";; esac
      pass "N1-B-NETNS-002 SSH v4 marker file transfer from a to b"
    else
      fail "SSH v4 remote file read failed"
    fi
    if out=$(ssh_from_a root@fd00::2 "cat $WORK/b/received-v6.txt"); then
      printf '%s\n' "$out"
      case "$out" in *XNET-SSH-FILE-MARKER-7c3e9a*) ;; *) fail "SSH v6 received file content mismatch";; esac
      pass "N1-B-NETNS-002 SSH v6 marker file transfer from a to b"
    else
      fail "SSH v6 remote file read failed"
    fi
    echo "--- busybox httpd in b over mesh v4/v6 ---"
    printf 'XNET-HTTP-MARKER-7c3e9a\n' > "$WORK/b/www/marker.txt"
    start_bg httpd4 ip netns exec b httpd -f -p 100.64.0.2:8080 -h "$WORK/b/www"
    start_bg httpd6 ip netns exec b httpd -f -p "[fd00::2]:8080" -h "$WORK/b/www"
    sleep 0.5
    printf '+ ip netns exec b ss -ltn\n'
    ip netns exec b ss -ltn
    ip netns exec b ss -ltn | grep -F -q '100.64.0.2:8080' || fail "httpd is not listening on 100.64.0.2:8080"
    ip netns exec b ss -ltn | grep -F -q '[fd00::2]:8080' || fail "httpd is not listening on fd00::2:8080"
    printf '+ ip netns exec a curl -fsS --max-time 5 http://100.64.0.2:8080/marker.txt\n'
    if body=$(ip netns exec a curl -fsS --max-time 5 http://100.64.0.2:8080/marker.txt); then
      printf '%s\n' "$body"
      case "$body" in *XNET-HTTP-MARKER-7c3e9a*) ;; *) fail "HTTP v4 marker mismatch";; esac
      pass "N1-B-NETNS-002 HTTP GET over mesh IPv4"
    else
      fail "HTTP GET over mesh IPv4 failed"
    fi
    printf '+ ip netns exec a curl -g -fsS --max-time 5 http://[fd00::2]:8080/marker.txt\n'
    if body=$(ip netns exec a curl -g -fsS --max-time 5 'http://[fd00::2]:8080/marker.txt'); then
      printf '%s\n' "$body"
      case "$body" in *XNET-HTTP-MARKER-7c3e9a*) ;; *) fail "HTTP v6 marker mismatch";; esac
      pass "N1-B-NETNS-002 HTTP GET over mesh IPv6"
    else
      fail "HTTP GET over mesh IPv6 failed"
    fi
    echo "--- TCP and UDP echo in b over mesh v4/v6 ---"
    start_echo_servers b 100.64.0.2 fd00::2
    run_echo_marker a tcp 100.64.0.2 XNET-APP-TCP-ECHO-V4-7c3e9a
    pass "N1-B-NETNS-002 TCP echo over mesh IPv4"
    run_echo_marker a tcp fd00::2 XNET-APP-TCP-ECHO-V6-7c3e9a
    pass "N1-B-NETNS-002 TCP echo over mesh IPv6"
    run_echo_marker a udp 100.64.0.2 XNET-APP-UDP-ECHO-V4-7c3e9a
    pass "N1-B-NETNS-002 UDP echo over mesh IPv4"
    run_echo_marker a udp fd00::2 XNET-APP-UDP-ECHO-V6-7c3e9a
    pass "N1-B-NETNS-002 UDP echo over mesh IPv6"
    echo "--- teardown ---"
    node_cli a down --config "$WORK/a/config.json"
    node_cli b down --config "$WORK/b/config.json"
    assert_no_adapter
    pass "N1-B-NETNS-002 COMPLETE"
    cleanup_all
  } > "$receipt" 2>&1
  chmod 644 "$receipt"
  cat "$receipt"
}

section_stock_wireguard() {
  receipt="$OUT/n1-stock-wireguard.txt"
  {
    print_env
    echo "===== N1-B-NETNS-003: stock kernel WireGuard peer interop through the alpha adapter ====="
    cleanup_all
    mkdir -p "$WORK/keys" "$WORK/a" "$WORK/c" /run/xnet/a
    echo "--- underlay topology a <-> c (10.99.2.1/24 <-> 10.99.2.2/24) ---"
    printf '+ ip netns add a; ip -n a link set lo up\n'
    ns_add a
    printf '+ ip netns add c; ip -n c link set lo up\n'
    ns_add c
    printf '+ ip link add vla1 type veth peer name vlb1; ip link set vla1 netns a; ip link set vlb1 netns c; ip -n a link set vla1 name eth0; ip -n c link set vlb1 name eth0\n'
    veth_pair a eth0 c eth0
    printf '+ ip -n a addr add 10.99.2.1/24 dev eth0\n'
    addr_add a 10.99.2.1/24 eth0
    printf '+ ip -n c addr add 10.99.2.2/24 dev eth0\n'
    addr_add c 10.99.2.2/24 eth0
    printf '+ ip -n a link set eth0 up\n'
    iface_up a eth0
    printf '+ ip -n c link set eth0 up\n'
    iface_up c eth0
    gen_keypair a
    gen_keypair c
    echo "public_key_alpha=$(cat "$WORK/keys/a.pub")"
    echo "public_key_gamma=$(cat "$WORK/keys/c.pub")"
    cat > "$WORK/a/config.json" <<EOF
{
  "device": "alpha",
  "interface": "wg0",
  "private_key": "$(cat "$WORK/keys/a.key")",
  "listen_port": 51820,
  "addresses": ["100.64.0.1/32", "fd00::1/128"],
  "routes": ["100.64.0.3/32", "fd00::3/128"],
  "peers": [
    {
      "device": "gamma",
      "public_key": "$(cat "$WORK/keys/c.pub")",
      "allowed_ips": ["100.64.0.3/32", "fd00::3/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51831",
        "underlay_bind": "0.0.0.0:51824",
        "underlay_peer": "10.99.2.2:51820"
      }
    }
  ],
  "adapter_binary": "/n1/bin/xnet-adapter",
  "state_dir": "/run/xnet/a"
}
EOF
    chmod 600 "$WORK/a/config.json"
    write_config_redacted "$WORK/a/config.json"
    echo "gamma stock endpoint 10.99.2.1:51824 is alpha adapter underlay_bind 0.0.0.0:51824 on the a<->c link"
    echo "--- alpha node up (xnet node + adapter) ---"
    node_cli a up --config "$WORK/a/config.json"
    node_cli a status --config "$WORK/a/config.json"
    pass "N1-B-NETNS-003 alpha node converged with gamma adapter"
    echo "--- gamma stock kernel WireGuard configured with stock wg tool ---"
    show ip -n c link add wg0 type wireguard
    show ip -n c addr add 100.64.0.3/32 dev wg0
    show ip -n c addr add fd00::3/128 dev wg0
    show ip -n c link set wg0 up
    show ip -n c route add 100.64.0.1/32 dev wg0
    show ip -n c route add fd00::1/128 dev wg0
    printf '+ ip netns exec c wg set wg0 private-key %s listen-port 51820 peer %s endpoint 10.99.2.1:51824 allowed-ips 100.64.0.1/32,fd00::1/128\n' "$WORK/keys/c.key" "$(cat "$WORK/keys/a.pub")"
    ip netns exec c wg set wg0 private-key "$WORK/keys/c.key" listen-port 51820 \
      peer "$(cat "$WORK/keys/a.pub")" endpoint 10.99.2.1:51824 \
      allowed-ips 100.64.0.1/32,fd00::1/128
    printf '+ ip -n c link show wg0\n'
    ip -n c link show wg0
    printf '+ ip -n c addr show wg0\n'
    ip -n c addr show wg0
    printf '+ ip -n c route show table main dev wg0\n'
    ip -n c route show table main dev wg0
    printf '+ ip netns exec c wg show wg0\n'
    ip netns exec c wg show wg0
    start_echo_servers c 100.64.0.3 fd00::3
    echo "--- phase 1: stock peer gamma initiates handshake to alpha responder ---"
    printf '+ ip netns exec c wg show wg0 latest-handshakes\n'
    ip netns exec c wg show wg0 latest-handshakes
    printf '+ ip netns exec a wg show wg0 latest-handshakes\n'
    ip netns exec a wg show wg0 latest-handshakes
    if show ip netns exec c ping -c 2 -W 3 100.64.0.1; then
      pass "N1-B-NETNS-003 gamma (stock wg initiator) ping alpha over mesh IPv4"
    else
      fail "gamma -> alpha IPv4 ping failed"
    fi
    if show ip netns exec c ping6 -c 2 -W 3 fd00::1; then
      pass "N1-B-NETNS-003 gamma (stock wg initiator) ping alpha over mesh IPv6"
    else
      fail "gamma -> alpha IPv6 ping failed"
    fi
    printf '+ ip netns exec a wg show wg0\n'
    ip netns exec a wg show wg0
    printf '+ ip netns exec c wg show wg0\n'
    ip netns exec c wg show wg0
    hs_gamma_a=$(check_handshake a)
    hs_gamma_c=$(check_handshake c)
    echo "phase1_alpha_handshake=$hs_gamma_a phase1_gamma_handshake=$hs_gamma_c"
    pass "N1-B-NETNS-003 stock peer initiation produced a WireGuard handshake through the adapter"
    echo "--- phase 2: alpha restarts fresh and initiates handshake to stock gamma responder ---"
    node_cli a down --config "$WORK/a/config.json"
    node_cli a up --config "$WORK/a/config.json"
    node_cli a status --config "$WORK/a/config.json"
    sleep 1
    printf '+ ip netns exec a wg show wg0\n'
    ip netns exec a wg show wg0
    printf '+ ip netns exec c wg show wg0\n'
    ip netns exec c wg show wg0
    if show ip netns exec a ping -c 2 -W 3 100.64.0.3; then
      pass "N1-B-NETNS-003 alpha (initiator) ping gamma over mesh IPv4"
    else
      fail "alpha -> gamma IPv4 ping failed"
    fi
    if show ip netns exec a ping6 -c 2 -W 3 fd00::3; then
      pass "N1-B-NETNS-003 alpha (initiator) ping gamma over mesh IPv6"
    else
      fail "alpha -> gamma IPv6 ping failed"
    fi
    printf '+ ip netns exec a wg show wg0\n'
    ip netns exec a wg show wg0
    printf '+ ip netns exec c wg show wg0\n'
    ip netns exec c wg show wg0
    hs_alpha_a=$(check_handshake a)
    hs_alpha_c=$(check_handshake c)
    echo "phase2_alpha_handshake=$hs_alpha_a phase2_gamma_handshake=$hs_alpha_c"
    [ "$hs_alpha_a" -gt "$hs_gamma_a" ] || fail "alpha handshake timestamp did not advance as initiator"
    [ "$hs_alpha_c" -gt "$hs_gamma_c" ] || fail "gamma handshake timestamp did not advance as responder"
    pass "N1-B-NETNS-003 alpha initiation produced a fresh handshake with stock gamma as responder"
    start_echo_servers a 100.64.0.1 fd00::1
    echo "--- TCP and UDP across alpha <-> gamma in both directions ---"
    run_echo_marker a tcp 100.64.0.3 XNET-STOCK-TCP-A2G-V4-3b91
    pass "N1-B-NETNS-003 TCP alpha -> gamma over mesh IPv4"
    run_echo_marker a tcp fd00::3 XNET-STOCK-TCP-A2G-V6-3b91
    pass "N1-B-NETNS-003 TCP alpha -> gamma over mesh IPv6"
    run_echo_marker a udp 100.64.0.3 XNET-STOCK-UDP-A2G-V4-3b91
    pass "N1-B-NETNS-003 UDP alpha -> gamma over mesh IPv4"
    run_echo_marker a udp fd00::3 XNET-STOCK-UDP-A2G-V6-3b91
    pass "N1-B-NETNS-003 UDP alpha -> gamma over mesh IPv6"
    run_echo_marker c tcp 100.64.0.1 XNET-STOCK-TCP-G2A-V4-3b91
    pass "N1-B-NETNS-003 TCP gamma -> alpha over mesh IPv4"
    run_echo_marker c tcp fd00::1 XNET-STOCK-TCP-G2A-V6-3b91
    pass "N1-B-NETNS-003 TCP gamma -> alpha over mesh IPv6"
    run_echo_marker c udp 100.64.0.1 XNET-STOCK-UDP-G2A-V4-3b91
    pass "N1-B-NETNS-003 UDP gamma -> alpha over mesh IPv4"
    run_echo_marker c udp fd00::1 XNET-STOCK-UDP-G2A-V6-3b91
    pass "N1-B-NETNS-003 UDP gamma -> alpha over mesh IPv6"
    refresh_adapter_state /run/xnet/a/node-alpha.json
    printf '+ cat /run/xnet/a/adapter-gamma.state\n'
    cat /run/xnet/a/adapter-gamma.state
    check_counter_positive /run/xnet/a/adapter-gamma.state from_wg_pkts
    check_counter_positive /run/xnet/a/adapter-gamma.state from_underlay_pkts
    pass "N1-B-NETNS-003 alpha adapter forwarded WireGuard datagrams both ways for stock peer"
    echo "--- teardown ---"
    node_cli a down --config "$WORK/a/config.json"
    if ip -n a link show wg0 >/dev/null 2>&1; then fail "wg0 still present in a after down"; fi
    assert_no_adapter
    pass "N1-B-NETNS-003 COMPLETE"
    cleanup_all
  } > "$receipt" 2>&1
  chmod 644 "$receipt"
  cat "$receipt"
}

build_tools
for section in $SECTIONS; do
  echo "== section: $section =="
  case "$section" in
    two-peers) section_two_peers ;;
    applications) section_applications ;;
    stock-wireguard) section_stock_wireguard ;;
    *) echo "unknown section: $section" >&2; exit 2 ;;
  esac
done
echo "== done =="
