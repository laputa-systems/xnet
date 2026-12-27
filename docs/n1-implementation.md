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

`up` steps: validate config and the config file (regular non-symlink owned by root or the effective uid, mode 0600); create/configure the WireGuard interface via generic netlink (private key, listen port); add addresses; set link up; reconcile routes in the main table to exactly the config's routes; reconcile each WireGuard peer with endpoint `127.0.0.1:<wg_bind port>` and its allowed IPs (removing stale peers); start one adapter per peer (`xnet-adapter --wg-bind <wg_bind> --wg-upstream 127.0.0.1:<listen_port> --underlay-bind <underlay_bind> --underlay-peer <underlay_peer> --state <state_dir>/adapter-<device>.state`) and stop adapters whose peer changed or was removed; write a small JSON state file under `state_dir`. If a step fails, adapters started in that invocation are stopped and the command exits non-zero. `down` stops the adapters, deletes the interface (which removes its addresses and routes), and removes config-derived state files; it tolerates missing or malformed state JSON, can be repeated safely, and reports failures non-zero. `status` verifies interface, addresses, routes, peers, and adapter config/processes against the config, exits 0 only when converged, and prints each mismatch on stderr. The node CLI does not apply or clear the firewall table; `apply_firewall.xsh` is a separate step (called by the N1 harnesses and wired into node lifecycle only when N2's controller/policy layer exists).

## State, paths and privilege boundary (N1, lab-only)

- N1 is a lab slice. The node CLI runs with the privileges needed for netlink (root or `CAP_NET_ADMIN` in the namespace), and the adapter inherits the same uid. There is no privilege-separated helper yet; `docs/threat-model.md` records the helper boundary as N2/N5 work.
- `NodeConfig.state_dir` must be an absolute normalized path with no `..` or empty components. The node creates it mode 0700, refuses a symlink or a directory not owned by the effective uid, writes adapter state files with `O_NOFOLLOW|O_CREAT|O_EXCL`, mode 0600, and only deletes state files whose path is the config-derived `<state_dir>/adapter-<peer>.state` inside that directory.
- `NodeConfig.adapter_binary` must be an absolute normalized path; the node requires it to be a regular, executable, non-symlink file owned by root (or the effective uid) and not group/world writable.
- Config files carry the WireGuard private key; they must be root-owned mode 0600 in real use. The lab harness writes them under a private per-run directory and redacts keys from receipts.
- Allowed IPs and routes are restricted by validation: each peer's `allowed_ips` is a set of mesh host prefixes (`/32` in 100.64.0.0/10, `/128` in fd00::/8), distinct across peers and never the node's own addresses; `routes` must be exactly the union of peer allowed IPs. There is no default route, supernet, overlap or shadowing, and kernel WireGuard's allowed-ips is the authenticated-source binding the firewall relies on.
- Route isolation checks in the N1 receipts use stock `ip`/`wg` in the firewall harness and the node CLI in lane B/E harnesses; `status` does not check forwarding sysctls, and the harnesses assert them separately.

## Adapter CLI (native, direct mode for N1)

```
xnet-adapter --wg-bind 127.0.0.1:51831 --wg-upstream 127.0.0.1:51820 \
  --underlay-bind 0.0.0.0:51822 --underlay-peer 10.99.1.2:51822 \
  --state /run/xnet/adapter-beta.state
```

It binds the WireGuard-facing UDP socket on `wg_bind`, a UDP socket on `underlay_bind`, and forwards opaque datagrams both ways: datagrams arriving on `wg_bind` (from kernel WireGuard) go to `underlay_peer` from the underlay socket; datagrams arriving on the underlay socket from `underlay_peer` go to `wg_upstream`. Datagrams over `RELAY_BYTES` (65568) are dropped and counted; `sendto` retries on `EINTR`; each poll round forwards at most 64 datagrams per direction; `POLLERR`/`POLLHUP` are handled without spinning; the process handles `SIGTERM`/`SIGINT` by exiting cleanly after dumping counters. The state file holds JSON-free `key=value` counters (`from_wg_pkts`, `from_wg_bytes`, `from_underlay_pkts`, `from_underlay_bytes`, `drops`, `oversized`) and is written through an `O_NOFOLLOW|O_CREAT|O_EXCL` 0600 temporary file renamed into place at most every 5 seconds, on `SIGHUP`, and at exit. No plaintext inspection, no TLS yet.

## Firewall CLI (lane C)

```
xsh src/policy/apply_firewall.xsh --interface wg0 --self alpha --policy policy.json --devices devices.json
xsh src/policy/apply_firewall.xsh --clear
```

`devices.json` is a JSON list of `contracts.policy.DeviceAddress` (canonical mesh addresses, active flags); `policy.json` is a `contracts.policy.Policy`. The firewall installs an nftables table `xnet` (base input chain, policy drop) with a leading `iifname != "<interface>" accept` guard so underlay WireGuard UDP and non-mesh host traffic survive; every policy rule matches `iifname "<interface>"` exactly, so traffic arriving on `--interface` is accepted only when the ordered `contracts.policy` rules allow it for `--self`, and any unmatched or malformed input falls to the drop policy. `--clear` removes the table. Applying is idempotent (replaces an existing `xnet` table). Policies are encoded in one atomic nftables batch up to 4 MiB and split into ordered batches appended to the same default-drop chain above that; a split-batch failure leaves a more restrictive default-drop table and returns an error. Policy and device inputs are read from regular files only (symlinks, FIFOs and non-regular files are refused) with a 4 MiB bound. A concrete device name in a rule that is absent from `devices`/`self` is refused rather than compiled away. The unit tests cover compiler filtering, ordering, wildcard rules, ranges, IPv6 and malformed input; the kernel receipt (`tests/policy/receipts/n1-default-deny.txt`) covers allowed and denied ports, explicit deny-before-accept, empty-policy default deny, unlisted/unbound source drops on `wg0`, WireGuard allowed-ips source-spoof refusal, and route isolation (no default route, forwarding disabled, mesh routes only through the mesh interface) on a stock `ip`/`wg` topology.

## Lab harness

Namespace topology lives in the pinned Alpine container from `tests/netns/Dockerfile`: namespaces `a`, `b` (and `c` for stock WireGuard interop) joined by veth pairs with underlay `10.99.1.0/24`; mesh `100.64.0.0/10` and `fd00::/8`. Key material for the N1 lab is generated by the dev-only stock `wg genkey`/`wg pubkey` inside the harness and is not committed as product keys. Receipts record kernel, image digest, tool versions, commands and observed output.

Frozen N1 cases: `N1-B-NETNS-001` (stable v4/v6 peers), `N1-B-NETNS-002` (SSH/HTTP/TCP/UDP), `N1-B-NETNS-003` (stock WireGuard interop), `N1-C-NEG-001` (default deny and route isolation), `N1-E-NETNS-004` (teardown/restart), `N1-E-NEG-001` (zero plaintext on underlay).
