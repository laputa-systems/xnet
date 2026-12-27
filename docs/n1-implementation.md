# N1 static mesh vertical slice — implementation notes

N1 keeps the frozen N0 contracts and [backend decision](backend-decision.md): a local UDP packet adapter exposes a stable loopback endpoint to kernel WireGuard on Linux and forwards opaque WireGuard datagrams to the peer's underlay endpoint. This document records the N1 module boundaries, config format and lab harness so lanes do not overlap.

## Module boundaries

| Path | Owner | Purpose |
| --- | --- | --- |
| `src/contracts/node.xsh` | coordinator | `NodeConfig`, `NodePeer`, `AdapterConfig`, `parse_host_port`, `validate_node`, `validate_peer`, `validate_adapter` |
| `src/platform/linux/wg.xsh` | lane B | Kernel WireGuard via generic netlink (`WG_CMD_SET_DEVICE`/`WG_CMD_GET_DEVICE`): create interface, set private key, listen port, peers (public key, allowed IPs, endpoint), remove interface (rtnetlink) |
| `src/platform/linux/rtnetlink.xsh` | lane B | Link up/down, IPv4/IPv6 address add/del (RTM_NEWADDR/RTM_DELADDR), route add/del (RTM_NEWROUTE/RTM_DELROUTE), link delete (RTM_DELLINK), readback via `linux.network_dump` |
| `native/adapter/` | lane B | Minimal reviewed C adapter `xnet-adapter` (direct UDP forwarding for one peer; no TLS until N3) and `build.sh` |
| `src/node/node.xsh` | lane B | Node CLI: `up`, `down`, `status` from a `NodeConfig` JSON file, using the two platform modules and spawning one adapter process per peer |
| `src/policy/firewall.xsh`, `src/policy/apply_firewall.xsh` | lane C | Compile `contracts.policy.Policy` to nftables ingress rules for the mesh interface and apply/clear them through NETLINK_NETFILTER (no `nft` shell-out) |
| `tests/n1/`, `dev/n1/` | lane B / lane E | Harness scripts and committed receipts (never shipped) |

No component shells out to `ip`, `wg` or `nft` at runtime. The lab harness scripts under `tests/netns/` and `dev/n1/` are dev-only and may use pinned tools (`ip`, `wg`, `nft`, `tcpdump`, `openssh`, `busybox`, `curl`) inside the pinned Alpine container.

## Node config (JSON of `contracts.node.NodeConfig`)

```json
{
  "device": "alpha",
  "interface": "wg0",
  "private_key": "<base64 WireGuard private key>",
  "listen_port": 51820,
  "addresses": ["100.64.0.1/32", "fd00::1/128"],
  "routes": ["100.64.0.2/32", "fd00::2/128"],
  "peers": [
    {
      "device": "beta",
      "public_key": "<base64 WireGuard public key>",
      "allowed_ips": ["100.64.0.2/32", "fd00::2/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51831",
        "underlay_bind": "0.0.0.0:51822",
        "underlay_peer": "10.99.1.2:51822"
      }
    }
  ],
  "adapter_binary": "/path/to/xnet-adapter",
  "state_dir": "/run/xnet"
}
```

`up` steps: validate config; create/configure the WireGuard interface via generic netlink (private key, listen port); add addresses; set link up; add routes via the interface; add each peer via generic netlink with endpoint `127.0.0.1:<wg_bind port>`; start one adapter per peer (`xnet-adapter --wg-bind <wg_bind> --wg-upstream 127.0.0.1:<listen_port> --underlay-bind <underlay_bind> --underlay-peer <underlay_peer> --state <state_dir>/adapter-<device>.state`); write a small JSON state file under `state_dir`. `down` stops the adapters, deletes the interface (which removes its addresses and routes), and removes the state files. `status` reports whether the interface, addresses, routes, peers and adapter processes match the config. Both commands exit non-zero with a diagnostic when the system does not converge.

## Adapter CLI (native, direct mode for N1)

```
xnet-adapter --wg-bind 127.0.0.1:51831 --wg-upstream 127.0.0.1:51820 \
  --underlay-bind 0.0.0.0:51822 --underlay-peer 10.99.1.2:51822 \
  --state /run/xnet/adapter-beta.state
```

It binds the WireGuard-facing UDP socket on `wg_bind`, a UDP socket on `underlay_bind`, and forwards opaque datagrams both ways: datagrams arriving on `wg_bind` (from kernel WireGuard) go to `underlay_peer` from the underlay socket; datagrams arriving on the underlay socket from `underlay_peer` go to `wg_upstream`. Datagrams over `RELAY_BYTES` (65568) are dropped and counted; the process handles `SIGTERM`/`SIGINT` by exiting cleanly after dumping counters; the state file holds JSON-free `key=value` counters (`from_wg_pkts`, `from_wg_bytes`, `from_underlay_pkts`, `from_underlay_bytes`, `drops`, `oversized`). No plaintext inspection, no TLS yet.

## Firewall CLI (lane C)

```
xsh src/policy/apply_firewall.xsh --interface wg0 --self alpha --policy policy.json --devices devices.json
xsh src/policy/apply_firewall.xsh --clear
```

`devices.json` is a JSON list of `contracts.policy.DeviceAddress` (canonical mesh addresses, active flags); `policy.json` is a `contracts.policy.Policy`. The firewall installs an nftables table `xnet` (base input chain, policy drop) with a leading `iifname != "<interface>" accept` guard so underlay WireGuard UDP and non-mesh host traffic survive; every policy rule matches `iifname "<interface>"` exactly, so traffic arriving on `--interface` is accepted only when the ordered `contracts.policy` rules allow it for `--self`, and any unmatched or malformed input falls to the drop policy. `--clear` removes the table. Applying is idempotent (replaces an existing `xnet` table). Tests and receipts verify kernel enforcement with allowed and denied ports, source spoofing, wildcard rules, and route isolation (no default route, no forwarding, mesh routes only through the mesh interface).

## Lab harness

Namespace topology lives in the pinned Alpine container from `tests/netns/Dockerfile`: namespaces `a`, `b` (and `c` for stock WireGuard interop) joined by veth pairs with underlay `10.99.1.0/24`; mesh `100.64.0.0/10` and `fd00::/8`. Key material for the N1 lab is generated by the dev-only stock `wg genkey`/`wg pubkey` inside the harness and is not committed as product keys. Receipts record kernel, image digest, tool versions, commands and observed output.

Frozen N1 cases: `N1-B-NETNS-001` (stable v4/v6 peers), `N1-B-NETNS-002` (SSH/HTTP/TCP/UDP), `N1-B-NETNS-003` (stock WireGuard interop), `N1-C-NEG-001` (default deny and route isolation), `N1-E-NETNS-004` (teardown/restart), `N1-E-NEG-001` (zero plaintext on underlay).
