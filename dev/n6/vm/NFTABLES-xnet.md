# Narrow nftables rules for xnet in the installed Laputa image

Requirement record for laputa (`b1cd17bf`): xnet needs only two additions to
the image's existing drop-policy `/etc/nftables.conf` (loaded by the `firewall`
oneshot through `nfcrt`):

```nft
iifname "wg0" accept
udp dport 52840-52903 accept
```

Keep the image's existing input policy `drop`, `ct state established,related
accept`, `iif lo accept`, `tcp dport 22 accept`, ICMP/ICMPv6 accepts, forward
policy `drop` and the output chain (`policy accept` plus the existing skuid
rules). No accept-all input rule anywhere.

Why: `underlay_bind_base` is 52840 and the adapter binds `base + peer index` for
up to `MAX_NODE_PEERS = 64` peers (UDP 52840-52903); the probe socket is
`path_probe_bind` UDP 52900; `wg0` carries the mesh (SSH 22, Git 2222 on the
lab, DNS, echo). The stage-2 lab serves its cross-guest markers and host-key
fingerprints as UDP files on ports 52850-52857 inside that admitted range, so no
lab firewall exception is needed and the lab never edits `/etc/nftables.conf`.

The stage-2 drill's `firewall-narrow` check reads `/etc/nftables.conf`
read-only and records its SHA-256, asserting: input policy `drop` (never
`accept`), forward policy `drop`, output policy `accept`, `tcp dport 22 accept`,
`iifname "wg0" accept` (quoted or bare), and `udp dport 52840-52903 accept`.
