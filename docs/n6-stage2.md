# N6-F-UNIT-005 stage-2 installed Laputa contract (packaged xnet)

Stage-2 contract between xnet and laputa (`laputa-systems/laputa`, packaging lane
`b1cd17bf`) for running xnet as a normal installed Laputa system: a packaged
payload under `/usr/lib/xnet`, a normal `xinit` service unit, narrowly scoped
native nftables rules, enrolment that survives a reboot, and SSH and Git over
the mesh on the installed disk. Stage 1 (`N6-F-UNIT-003`, proof-hook injected
drill, lab accept-all input, lab accounts edit and no Git) stays recorded in
[`dev/n6/vm/README.md`](../dev/n6/vm/README.md); stage 2 is this document and
the drill in `dev/n6/vm/guest/stage2-*.xsh` driven by `dev/n6/vm/run.sh lab2-*`.

The installed disk image is never modified: the lab boots `qemu-img create -f
qcow2 -F raw -b <installed-disk> overlay.qcow2` and drives `format=qcow2` on
that overlay, so state written during the run persists across the reboot inside
the run and disappears with the overlay. The proof hook (`LAPUTA_PROOF_DISK`,
`LAPUTA_PROOF_PROGRAM=stage2-drill.xsh`) is used only to stage the drill and
lab inputs (`stage2-setup.xsh`); it does not start the xnet daemon.

## Stage split: 2a headless, 2b workstation desktop

Owner review `bd1a31ba` scopes stage 2 (`N6-F-UNIT-005`) to the installed
`qemu-workstation` aarch64 profile. The desktop profile is currently blocked on
the laputa side (x86_64-only chromium/play roots on aarch64, no
virgl/egl-headless on sentry HVF), so laputa builds an updated headless
`qemu-maintained` aarch64 image carrying the same xnet package, `xinit` unit,
narrow nftables rules, `git` and `oxish-client`. The lab runs **stage 2a** on
that installed headless disk first and records `profile=qemu-maintained
stage=2a desktop_session=not-exercised`; the same drill and host driver target
the `qemu-workstation` disk later (`XNET_VM_PROFILE=qemu-workstation
XNET_VM_DISK=... XNET_VM_KERNEL=...`, receipt
`dev/n6/vm/receipts/laputa-workstation-stage2.txt`), with the desktop session
(GUI) and no-SSH-server gap recorded as the remaining stage-2b residual.

**Stage 2b (planned 2026-12-29; plan in [docs/n5-n6-plan.md](n5-n6-plan.md) §7.1):**
laputa's x86_64 `qemu-workstation` installed disk is built on threadripper
(`laputa-installer-x86_64-qemu/laputa-target.img`, sha256 `d621f28a…`, kernel
`ea6ad39a…`, generation with `xnet`, `crabtables`, `git`, `oxish-client`,
`chromium`, `play`; no `oxish` server), so 2b runs there under KVM + virgl
(`doas smolrunners-launcher --cgroup /sys/fs/cgroup/experimental/qualification/<name>
--memory-max 12G -- qemu-system-x86_64`, GPUs `virtio-gpu-pci` +
`virtio-gpu-gl-pci,venus=on,blob=on,hostmem=256M`, `-display egl-headless`,
`-m 12G -smp 4`). Same stage-2 drill with two deltas: the desktop session is
exercised (`LAPUTA_WORKSTATION_PROOF=1` → `LAPUTA_WORKSTATION_READY` from the
console + compositor/wayland/Tinyland window checks from the guest) and the SSH
direction flips — the workstation has no SSH server, so alpha runs
`/usr/bin/ssh` and `git` out to beta over the mesh, where beta runs a
lab-staged x86_64 `oxish-server` (login 100.64.0.2:22, git mode 100.64.0.2:2222,
lab accounts file). aarch64 workstation stays blocked laputa-side
(chromium/play x86_64-only, epsh aarch64 link) and is recorded as a residual.

**Stage 2b result (2026-12-29, x86_64, threadripper KVM + virgl): passed.**
Receipt `dev/n6/vm/receipts/laputa-workstation-stage2-x86_64.txt` (xnet
`9ae107d`, laputa `9fbe0313`, installed disk sha256 `d621f28a…`, kernel
`ea6ad39a…`, QEMU 11.1.4, `install=packaged`, `desktop_session=exercised`,
`unit_patch=none shipped-unit-ok`, `trust_policy=not-needed`,
`xnet-pin=e591136c`, `launcher=launcher display=egl-headless`):
**alpha 19 PASS / 0 FAIL boot 1 + 14 PASS / 0 FAIL boot 2 (33 total); beta
9 + 9 PASS / 0 FAIL; zero-plaintext host PASS both boots** (markers absent
from the 81,120 B and 90,022 B alpha underlay pcaps).

- Boot: OVMF firmware (`-M q35,accel=kvm -vga none -cpu host -smp 4 -m 4G`,
  `edk2-x86_64-code.fd` + `edk2-i386-vars.fd`), installed ESP EFI bundle loads
  the profile kernel; the lab proof words travel in the SMBIOS OEM string
  `laputa.cmdline-extra=LAPUTA_WORKSTATION_PROOF=1 LAPUTA_PROOF_DISK=/dev/vdb
  LAPUTA_PROOF_PROGRAM=stage2-drill.xsh` (the installed EFI stub drops any
  word that is not `LAPUTA_NAME=value`). Root overlay `/dev/vda`, proof disk
  `/dev/vdb`. GPUs `virtio-gpu-pci` + `virtio-gpu-gl-pci,venus=on,blob=on,hostmem=256M`,
  `-display egl-headless`, VirtioSnd WAV audio, virtio keyboard/tablet/mouse.
  QEMU runs under `doas smolrunners-launcher --cgroup
  /sys/fs/cgroup/experimental/qualification/xnet-2b-<role>-<boot>
  --memory-max 5500M -- qemu-system-x86_64 …`.
- Desktop session: guest `desktop-session PASS` on both boots (one `tinyland`
  compositor + `tinyland-bar` in `/xinit/tinyland` as uid 1000,
  `/run/user/1000/tinyland-wayland-0.sock` and `wayland-0`, Tinyland
  control-socket state: 1 window Ghostty on workspace 1, tile, output
  1280x800), and laputa's `qemu-workstation-proof.xsh` (staged from laputa
  `guest/` into the proof payload and started by the drill on boot 1) driven
  to `LAPUTA_WORKSTATION_READY` and `LAPUTA_WORKSTATION_OK`: the host sees
  READY in the console and types `LAPUTA!` over the QEMU monitor (`sendkey`
  caps_lock/l/a/p/u/t/a/caps_lock/shift-1/ret); the proof then reports the
  empty desktop, compiled terminal, typed answer `!ATUPAL`, terminal+browser
  windows, browser sandbox/compositing/GPU, tile/monocle/workspaces, browser
  close and same-compositor session, ending `LAPUTA_WORKSTATION_OK`
  (`host-workstation-proof READY=1 OK=1 FAILED=0`). The xnet daemon stays up
  alongside the desktop (sync ok generation 2, direct path, dataplane).
- SSH/Git direction flipped (the workstation image ships `oxish-client` and
  `git`, no `oxish` server): beta runs a lab-staged x86_64 `oxish-server`
  0.2.0 (`oxish-0.2.0-x86_64-unknown-linux-musl.tar.xz` from the pinned
  ssh-build release `14ef69a2`, archive sha256 `b051a4da…`) from
  `/tmp/xnet-ssh/bin`: login mode on `100.64.0.2:22` (root, lab
  accounts/passwd/group files, lab host key persisted under
  `/var/tmp/xnet-lab`, operator `netlab` with `/usr/bin/xsh-login`), Git mode
  on `100.64.0.2:2222` as the unprivileged `laputa` account; beta serves its
  host key fingerprint over the LAN (`beta.git.key`, port 52856). Alpha runs
  the installed `/usr/bin/ssh` (oxish-client: `-i`, `--known-hosts`,
  `-o StrictHostKeyChecking=yes -o BatchMode=yes -p 22 user@host command`)
  and `/usr/bin/git` OUT to beta over the mesh: `ssh-out PASS` both boots
  (198/99 ms), `git-clone-over-xnet`/`git-push-over-xnet`/`git-clone-roundtrip`
  PASS both boots (247/173/223 ms boot 1, 249/169/256 ms boot 2) with
  beta's fingerprint pinned in known_hosts. Beta also records
  `desktop-session`, `peer-ssh-server`, `peer-git-server`.
- Reboot on the same overlays: `state-preserved`, `daemon-persist`
  (xinit-supervised, generation 2, path direct), `desktop-session`,
  `dataplane`, `ssh-out`, Git and `enrollment-persist PASS`
  (`enrolled_this_boot=no invite_absent=yes state_preserved=yes echo=ok
  ssh=ok git=ok`); idle PSS 27,400 kB (over the 5,120 kB target, recorded).
- Lab-only steps added for 2b (disposable overlay): IPv6 is enabled at runtime
  (`net.ipv6.conf.{all,default}.disable_ipv6=0` in `stage2-setup.xsh`) because
  `laputa-net` ships `1` and `qemu-workstation` (composed from
  `qemu-developer`) omits `laputa-net-ipv6`, so xnet's `fd00::1/128` wg0
  address failed with `EACCES`; beta's oxish binaries/host key/accounts are
  staged by the lab; memory is 4G (`qemu-workstation` inherits
  `qemu-tinyland-browser`'s 4096M; `-m 12G` hung this kernel in early boot on
  threadripper) and each VM gets `--memory-max 5500M` (the shared 32G
  experimental cgroup tree refused 2x12G admission).
- Residuals: aarch64 `qemu-workstation` stays blocked laputa-side
  (chromium/play x86_64-only, epsh aarch64 link); `laputa-net-ipv6` is not
  composed into `qemu-workstation`/`qemu-developer`; the image pin
  `e591136c` predates the daemon probe-RTT fix `f5999e4` (the unit's
  `--tick-ms 200` still upgrades to direct); beta is a second VM from the
  same disk as the lab SSH/Git peer; idle PSS over target.

## Package layout xnet expects installed

| Path | Owner | Mode | Notes |
| --- | --- | --- | --- |
| `/usr/lib/xnet/src/` | xnet package | dirs 0755, files 0644 | xnet module tree (`src/`); `XSH_MODULE_PATH=/usr/lib/xnet/src` |
| `/usr/lib/xnet/bin/xsh` | xnet package | 0755 | pinned XSH runtime `release-7455894643bc47e87b0b9a108772652d0dbc5203`, aarch64 Linux musl, sha256 `3e9a6335d33260c567e89f6ba7718c02784d4cd5dc2ebf92fb4faca054aae548`, 24,828,488 B; xnet calls `crypto.ed25519_*`/`crypto.x25519_public` from this pin (XSH-720/721) |
| `/usr/lib/xnet/bin/xnet-adapter` | xnet package | 0755 | static aarch64 `xnet-adapter` (N5 build `6f093ade18f60b2eac0ba977c0c716e6b190d1e8c5b1af6884215d5c09806c97`, 19,804,776 B) until `N6-B-UNIT-003` retires it; the receipt records the digest actually installed |
| `/etc/xnet/` | xnet package | dir 0755 | ships **no** config; the lab writes `/etc/xnet/agent.json` and `/etc/xnet/ca.pem` (lab steps) |
| `/etc/xnet/ca.pem` | lab (each boot, identical bytes) | 0600 | lab controller/relay CA (`ca_file` and `relay_ca_file` in `agent.json`); it lives under `/etc/xnet` because the packaged unit's `confine.read` covers `/usr`, `/etc`, `/proc`, `/var/lib/xnet` but not `/tmp` |
| `/etc/xnet/agent.json` | lab (boot 1) then `agent.xsh enroll` | 0600 | `contracts.node.AgentConfig`: `device`, `interface wg0`, `listen_port 51820`, `controller` (`address`, `port`, `server_name`, `ca_file`, `ca_sha256`), `adapter_binary /usr/lib/xnet/bin/xnet-adapter`, `state_dir /var/lib/xnet`, `wg_bind_base 51830`, `underlay_bind_base 52840`, `lease_ms`, `relay_ca_file`, optional path/daemon fields (`path_probe_bind`, `path_candidates`, `path_direct_peers`, `path_fallback_mode`, `sync_interval_ms`); `wg_private_key` and `control_seed` are written by `enroll` |
| `/var/lib/xnet/` | xnet package | dir 0700 | durable state on the installed STATE partition (`/var` is bound from STATE): `map.bin`, `relay.json`, `relay.grant`, `routes.json`, `routes.state`, `policy.json`, `zone.json`, `split.json`, `daemon.status.json`, `path-<peer>.conf`, `adapters.json`, `adapter-<peer>.state`, `adapter-<peer>.log`; every file 0600 |
| `/run/xnet/` | runtime (tmpfs) | dir 0700 | `stop` and `reload` files for the daemon; recreated every boot (the lab setup creates it if absent) |
| `/usr/lib/xinit/services/xnet.xsh` | xinit unit (package; provisional lab fallback) | 0644 | longrun, targets `boot`, `dependencies.need` `firewall` and `net`, restart `always` 1000..30000 ms stable 10000 ms, logging `append` |
| `/usr/bin/oxish-server`, `/usr/bin/oxish-keygen`, `/usr/bin/oxish-session` | `oxish` package (already in `qemu-maintained`) | 0755 | login server on 22 (stage-1 SSH check) and Git-mode server on beta |
| `/usr/bin/git`, `/usr/bin/git-upload-pack`, `/usr/bin/git-receive-pack` | `git` package (added for stage 2a/2b) | 0755 | Git 2.56.0 static-pie |
| `/usr/bin/ssh`, `/usr/bin/oxish-scp`, `/usr/bin/oxish-sftp` | `oxish-client` package (added) | 0755 | owned SSH client; Git finds `ssh` in `/usr/bin` first; `ssh -G` accepts Git's options (`package oxish-client` proof) |

The drill checks the layout and records the installed digests (`package` check
on alpha, `peer-package` on beta). `/usr/lib/xnet/src` in the image is the xnet
package version built by laputa; the receipt records the image commit/digest
and the packaged `daemon.xsh` digest.

## xinit service invocation

The unit (shipped by the xnet package as `/usr/lib/xinit/services/xnet.xsh`;
the provisional lab fallback writes the same record before `xinit scan boot`
starts, see below) launches:

```text
/usr/lib/xnet/bin/xsh /usr/lib/xnet/src/node/daemon.xsh \
  --agent /etc/xnet/agent.json \
  --stop-file /run/xnet/stop \
  --reload-file /run/xnet/reload \
  --tick-ms 500
```

with environment `XSH_MODULE_PATH=/usr/lib/xnet/src` (and `PATH`). XSH resolves
non-standard modules only through `XSH_MODULE_PATH`; verified locally with the
pinned runtime — `use node.daemon` fails without it (`only standard modules can
be imported`) and `process.command_argv(..., env: {...})` merges with the
service's environment, so the unit needs only that variable. The unit must not
set `run_as` (the daemon needs root for kernel WireGuard generic netlink,
rtnetlink, nftables and spawning the adapter).

Service record shape (`process.command_argv`, `kind: "longrun"`, `targets:
["boot"]`, `dependencies: {need: ["firewall", "net"]}`, `restart: {mode:
"always", delay_ms: 1000, max_delay_ms: 30000, stable_after_ms: 10000}`,
`logging: "append"`), matching `packages/oxish/service.xsh` conventions.
Laputa's packaging recipe (`packages/xnet/service.xsh`, branch
`feat/xnet-stage2`) was inspected while preparing this lane: it carries the
same argv, `env: {XSH_MODULE_PATH: "/usr/lib/xnet/src"}`, `need: ["firewall",
"net"]`, `restart` always 1000..30000/10000, `stop_timeout_ms: 10000`, logging
append, and a `confine` block (`read: ["/usr", "/etc", "/proc",
"/var/lib/xnet"]`, `write: ["/etc/xnet", "/var/lib/xnet", "/run/xnet"]`,
`network: true`). The lab therefore keeps the CA under `/etc/xnet/ca.pem` (not
`/tmp/xnet-lab/certs/ca.pem`, which the confined daemon could not read) and
requires no config under `/tmp`.

Lifecycle as built:

1. Boot 1: `rc.boot` runs `firewall` (nfcrt loads `/etc/nftables.conf`) and
   `net`; then `xinit scan boot` starts `xnet` once both are ready.
2. Before enrolment the config has empty keys; `daemon.xsh` validates with
   `validate_agent_keys` (`config error`, exit 2), so `xinit` restarts it with
   backoff. The drill enrolls once with the packaged
   `/usr/lib/xnet/bin/xsh /usr/lib/xnet/src/node/agent.xsh enroll --agent
   /etc/xnet/agent.json --invitation /tmp/xnet-lab/invite.bin`, which rewrites
   `/etc/xnet/agent.json` atomically with `control_seed` and `wg_private_key`,
   then requests a normal service restart (`/usr/bin/xinit restart xnet`,
   queued to the scanner inbox) so the supervised daemon starts immediately with
   the enrolled config. The drill never spawns `daemon.xsh` itself.
3. The daemon's first tick syncs with the controller, writes `map.bin`,
   `relay.json`/`relay.grant`, routes/policy/DNS payloads, path files and
   `daemon.status.json`, and supervises the adapter. A later config change can
   be signalled by touching `/run/xnet/reload` (reload) or writing `rotate`
   (online key rotation) without restarting.
4. Supervision evidence (`daemon-sync` / `daemon-persist` / `peer-*` checks):
   `daemon.status.json` `state=running`, `generation>=1`, `peers>=1`; the
   `pid` equals `/usr/bin/xinit status xnet`'s `pid=`, xinit state `running`,
   desired `up`; `/proc/<pid>/cgroup` places the daemon under `/xinit/xnet`;
   `/proc/<pid>/cmdline` carries `/usr/lib/xnet/src/node/daemon.xsh` and
   `/etc/xnet/agent.json`; `/proc/<pid>/environ` records whether
   `XSH_MODULE_PATH=/usr/lib/xnet/src` is present.

## Narrow native nftables ruleset

Laputa owns the image `/etc/nftables.conf` (loaded by the `firewall` oneshot
through `nfcrt`). The ruleset keeps the image's existing `policy drop` input
chain and adds only the xnet ports and the mesh interface:

```nft
flush ruleset

table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif lo accept
		tcp dport 22 accept
		meta l4proto icmp accept
		icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request } accept
		icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
		icmpv6 type mld-listener-query ip6 saddr fe80::/10 accept
		ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
		iifname "wg0" accept
		udp dport 52840-52903 accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
	}

	chain output {
		type filter hook output priority filter; policy accept;
		meta skuid 123 tcp dport 4460 accept
		meta skuid 123 udp dport 123 accept
		tcp dport 4460 drop
		udp dport 123 drop
	}
}
```

Why these two additions: `underlay_bind_base` is 52840 and the adapter binds
`base + peer index` for up to `MAX_NODE_PEERS = 64` peers, so the lab direct
underlay traffic is UDP 52840 and the probe socket is `path_probe_bind` UDP
52900 (range 52840–52903); the mesh interface `wg0` carries all SSH, Git, DNS
and echo traffic. Existing TCP 22 (oxish), ICMP, established/related, output
policy accept and forward policy drop stay unchanged; there is no accept-all
input replacement anywhere. The lab never edits `/etc/nftables.conf` on stage 2.

Consequence for lab signalling: stage 1 served cross-guest lab markers and host
key fingerprints over TCP ports 18080–18093 on the lab LAN, which the narrow
ruleset drops (only TCP 22 is admitted, owned by `oxish-server`). Stage 2
instead serves small marker/fingerprint files over UDP ports **inside** the
admitted 52840–52903 range (`lan-serve-udp.xsh`; 52850–52857 are reserved for
the lab: 52840 is the direct underlay and 52900 the probe socket). No extra
firewall exception is needed for the lab. The DNS split upstream stub binds
alpha's own LAN address, so its packets arrive as loopback input (`iif lo
accept`).

**Stage-2a image state (2026-12-29):** laputa PR #296 head `9fbe0313` (built
on `0deb6197`) ships the unit with `confine.read: ["/usr", "/etc", "/proc",
"/var/lib/xnet", "/var/lib/laputa/trust", "/dev/null"]`, argv `--tick-ms 200`,
the narrow nftables rules, `git` and `oxish-client`; installed disk sha256
`26aac4beb84dee8b596f46483ea9fa6e04684f4c12d267dc9f8e5f416e0e9d05` (kernel
`4768feae…`). With that unit the lab's trust-policy regularization and unit
patch are skipped (`trust_policy=not-needed unit-reads-trust`,
`unit_patch=none already-patched`). Earlier images (`f5e41efd…`) lacked
`/var/lib/laputa/trust` and `/dev/null` in `confine.read` and used
`--tick-ms 500`; the lab setup supports those with recorded overlay patches
(`trust_policy=regularized`, `unit_patch=applied=…`), reported in the receipt
header and caveat.

`firewall-narrow` check (`alpha`, boot 1) is a read-only inspection of
`/etc/nftables.conf` (the image has no `nft` binary; the firewall module's
readback limit is already recorded in `docs/acceptance.md`): it records the
file's SHA-256 and asserts input policy drop (never accept), forward drop,
output accept, `tcp dport 22 accept`, `iifname "wg0" accept`, and
`udp dport 52840-52903 accept`.

## Durable enrolment flow

State partition bind: the installed system binds `/etc`, `/home` and `/var`
from the STATE partition (xfs, GPT name `LAPUTA_STATE`,
`system/installed_state.xsh`), so `/etc/xnet/agent.json`, `/etc/oxish/*`,
`/var/lib/xnet/*` and the lab's `/var/tmp/xnet-lab/boot` counter persist across
a reboot; `/tmp` and `/run` are tmpfs and are recreated.

- **Boot 1.** The proof hook runs `/run/laputa-proof/setup.xsh` (staged from
  `dev/n6/vm/guest/stage2-setup.xsh`) during `rc.boot`, before `xinit scan
  boot`. The lab setup stages `/tmp/xnet-lab`, increments the persistent boot
  counter (`/var/tmp/xnet-lab/boot` 0 -> 1), writes `/etc/xnet/agent.json`
  (lab config, empty keys, 0600), stages the lab CA to `/etc/xnet/ca.pem`
  (0600, re-staged identically each boot) and the one-time invitation
  `/tmp/xnet-lab/invite.bin`, ensures `/run/xnet` exists, and installs the drill
  to `/usr/lib/laputa/stage2-drill.xsh`. `firewall` and `net` come up, `xinit`
  starts the `xnet` service; the daemon exits on the un-enrolled config and
  restarts with backoff; the drill waits for `net` (eth1 static lab address,
  eth0 slirp DHCP), enrolls alpha with the invitation (controller assigns
  100.64.0.1), removes the staged invitation, runs `xinit restart xnet`, and
  waits for the supervised daemon to sync (`daemon-sync`, generation 2, peers
  1). Beta waits for alpha's `enrolled` LAN marker, enrolls as 100.64.0.2, and
  restarts its own service the same way.
- **Same-run reboot.** After the boot-1 pass (direct path, dataplane, roam
  fallback to relay on the LAN link flap, relay restart recovery, link restore,
  host `stop`/`cont` suspend, private DNS, idle memory, SSH beta->alpha, Git
  round trip) alpha serves `phase1-done`, both roles `fs.sync()` and print
  `XNET_EVENT reboot-request`. The host quits both QEMU processes and relaunches
  them with the **same qcow2 overlays**, proof disks and command line (new
  serial logs `console-<role>-boot2.log`). Overlay writes, including the STATE
  partition, persist.
- **Boot 2.** `rc.boot` re-runs the proof hook; setup reads the persistent
  counter (1 -> 2), re-stages the tmpfs lab inputs (certs, lab SSH key,
  `lab.env`, helpers) but **leaves `/etc/xnet/agent.json` untouched and stages
  no invitation** (removes the payload copy). `xinit` starts the `xnet` service
  from the image package with the persisted enrolled config. The drill does
  not enroll: it checks the invitation is absent, `agent.json` still carries
  `control_seed` and `wg_private_key`, `/var/lib/xnet/map.bin` and
  `daemon.status.json` survived, the xinit-supervised daemon is running and
  synced (`daemon-persist`, `peer-daemon-persist`), and echo, SSH and Git work
  again; alpha then emits `XNET_CHECK enrollment-persist PASS`.

Lab-only steps, explicitly (all on the disposable overlay; the installed disk
image is never changed):

1. Writing `/etc/xnet/agent.json` on boot 1 only (the package ships `/etc/xnet`
   with no config) and the lab CA `/etc/xnet/ca.pem` each boot (identical
   bytes; under `/etc/xnet` because of the unit's read confinement).
2. Staging the one-time invitation from the proof disk and consuming it on
   boot 1; not staging it on boot 2.
3. Static lab LAN address 10.99.1.11/10.99.1.12 on eth1 via rtnetlink
   (`guest/labnet.xsh`); eth0 stays slirp DHCP.
4. Lab SSH keypair (host `ssh-keygen`) staged in the payload; alpha appends the
   lab key to `/etc/oxish/accounts` **only if the accounts file does not already
   carry it** (recorded as `accounts-edit=appended|none`), backing up the
   original bytes and mode under `/var/tmp/xnet-lab/accounts.orig`, restarts
   `oxish` through xinit, and restores the original at the end of boot 2
   (`accounts-restore=restored`). Beta never edits accounts.
4b. Trust policy: Laputa installs the XSH TLS policy as the symlink
   `/etc/laputa/trust-policy -> ../../var/lib/laputa/trust/active/trust-policy`.
   XSH's TLS client reads that path on every handshake (`TrustGuard::capture`),
   and Landlock resolves the symlink to `/var/lib/laputa/trust/...`, which is
   **not** in the packaged unit's `confine.read` (`/usr`, `/etc`, `/proc`,
   `/var/lib/xnet`) — the confined daemon's sync fails with
   `denied: controller TLS handshake failed: /etc/laputa/trust-policy:
   Permission denied (os error 13)`. The lab setup replaces the symlink with a
   regular file of the same bytes at the same path (`trust_policy=regularized
   sha256=… link_target=…`, original bytes and link target under
   `/var/tmp/xnet-lab/trust-policy.{orig,link}`; boot 2 records
   `trust_policy=regular-file`). **Proper fix (laputa): add
   `/var/lib/laputa/trust` to the `xnet` unit's `confine.read`** (or ship a
   regular file); remove the lab step once the unit reads the policy target.
5. Host lab controller (TLS, loopback port 8443, controller state SQLite),
   relay (TLS, loopback 1443) with dev-only openssl CA/certs, invitations,
   policy-set allow-all; guests reach them at 10.0.2.2 via slirp. Lab marker
   and fingerprint UDP servers; lab DNS server/stub and echo servers; tools
   `probe`, `dns_client`, `dns_stub` from the proof disk (not part of the
   package).
6. `/run/xnet` created by setup if absent (tmpfs); qcow2 overlays and the
   quit/relaunch reboot; `fs.sync()` before the reboot request.
6b. Git server runs as the unprivileged `laputa` account (`oxish-server` Git
   mode refuses root); its host key is a same-bytes copy of the installed
   `/etc/oxish/host_ed25519_key` under `/tmp/xnet-git/host_key` and the bare
   repo, authorized_keys and scratch HOME under `/tmp/xnet-git` are owned by
   that account. Nothing installed is changed.

7. Optional provisional lab install (`install=provisional-lab`): only when the
   image does not yet ship the package (`/usr/lib/xnet/src/node/daemon.xsh` or
   the unit missing); setup installs the staged payload into `/usr/lib/xnet`,
   creates `/etc/xnet` 0755 and `/var/lib/xnet` 0700, and writes the lab
   provisional unit `xinit-xnet.xsh` to `/usr/lib/xinit/services/xnet.xsh`.
   This runs in `rc.boot` before `xinit scan boot`, so the scanner picks the
   unit up on boot 1. It is labelled provisional in the receipt and does not
   change `/etc/nftables.conf`; a packaged image is reported `install=packaged`.

Never done on stage 2: starting `daemon.xsh` from the drill or proof hook;
editing `/etc/nftables.conf`; writing the installed disk image itself.

## SSH and Git over xnet design

**SSH beta -> alpha** (same check as stage 1): alpha serves its installed
`/etc/oxish/host_ed25519_key` SHA256 fingerprint (`oxish-keygen -l -f`) over
the lab LAN as UDP marker `alpha.fpr` (port 52855); beta fetches it and runs
the native XSH SSH client (`guest/ssh-check.xsh` under `/usr/lib/xnet/bin/xsh`)
to alpha's mesh address 100.64.0.1:22 as the resolved operator
(`resolve_operator`, the first `/etc/oxish/accounts` user), with the pinned
host-key fingerprint, running one XSH source command that prints the marker.
The host key and accounts file live on STATE `/etc` and persist across the
reboot, so boot 2 repeats the same check without edits.

**Git over xnet** (alpha clones/pushes to beta's bare repo over the mesh):

- Server (beta, lab-started on the mesh address after beta's daemon sync):
  `/usr/bin/oxish-server -p 2222 --bind 100.64.0.2 --host-key-file
  /tmp/xnet-git/host_key --repo-root /tmp/xnet-git/srv --git-dir
  /usr/bin --authorized-keys /tmp/xnet-git/authorized_keys --user git`.
  `--bind` is required (default is 127.0.0.1). `--git-dir /usr/bin` is the git
  install (`/usr/bin/git-upload-pack`, `/usr/bin/git-receive-pack`);
  `oxish-session` is found as a sibling of `oxish-server` in `/usr/bin`.
  **`oxish-server` Git mode refuses to run as root** (`Error: refusing to run
  as root; use a dedicated unprivileged Git account`, `Server::new`), so the
  lab spawns it as the image's unprivileged `laputa` account (uid 1000 from
  `/etc/passwd`; `probe` fallback) via `process.with_credentials`, and copies
  the host key bytes to `/tmp/xnet-git/host_key` (same key, same fingerprint)
  with the whole `/tmp/xnet-git` tree owned by that account. `/tmp/xnet-git` is
  tmpfs, separate from the 0700 `/tmp/xnet-lab`, because the unprivileged
  account cannot traverse a 0700 root-only directory; the tree is rebuilt each
  boot.
  `authorized_keys` is `git-access="write" <lab pubkey>` (0600, owned by the
  server user in its 0700 dir, as oxish-server's private-file rule requires).
  Bare repo created by `/usr/bin/git init --quiet --bare -b main
  /tmp/xnet-git/srv/app.git` run as that account. Host key is beta's
  installed `/etc/oxish/host_ed25519_key` (created by the `oxish-hostkey`
  oneshot, persisted on STATE `/etc`); beta serves `fp=SHA256:...` and
  `pub=ssh-ed25519 ...` over the lab LAN UDP port 52856. Server readiness is
  the log line `listening for connections` with the pid alive (a bare TCP
  connect probe can succeed on the listener backlog after `Server::new` has
  already refused root and exited).
- Pin (alpha): fetch beta's key file over the LAN, recompute the fingerprint of
  the served public key with `/usr/bin/oxish-keygen -l -f`, refuse on mismatch
  (`reason=hostkey-fingerprint-mismatch`), and write `[100.64.0.2]:2222
  ssh-ed25519 ...` to `$HOME/.ssh/known_hosts` in a scratch HOME
  (`/tmp/xnet-lab/git-client/home`, `.ssh` 0700, `id_ed25519` 0600 from the lab
  key). This mirrors stage 1's fingerprint pinning; `oxish-client` refuses an
  unknown or changed host key and never writes `known_hosts` itself.
- Client (alpha): `/usr/bin/git` (2.56.0) with `GIT_SSH_COMMAND=/usr/bin/ssh`
  (the `oxish-client` binary; Git also looks for `ssh` beside `git` in
  `/usr/bin` first), `HOME=<scratch>`, `SSH_AUTH_SOCK=""`, `GIT_CONFIG_NOSYSTEM=1`
  and lab author/committer identity env. Remote
  `ssh://git@100.64.0.2:2222/app.git`. Checks: clone the empty bare repo
  (`git-clone-over-xnet`), write `marker.txt`, `add`, `commit`, `push origin
  HEAD:main` (`git-push-over-xnet`, with commit rev and marker sha256), clone
  again into a second directory and compare content and sha256
  (`git-clone-roundtrip`). Marker sha256 is computed by `guest/digest.xsh`
  under the packaged runtime (`hash.sha256` accepts a Path).
- Missing tooling is recorded honestly: no `/usr/bin/git` ->
  `XNET_CHECK git UNSUPPORTED reason=no-git-in-image`; no `/usr/bin/ssh` ->
  `UNSUPPORTED reason=no-ssh-client-in-image`. The stage-2a image carries both;
  `qemu-maintained` previously lacked them (stage-1 limitation).

Confirmed in the laputa tree (read-only survey): `qemu-workstation` composes
`qemu-developer` (`git`, `oxish-client` -> `/usr/bin/ssh`) and
`qemu-tinyland-*`; `oxish-server`/`oxish-keygen`/`oxish-session` come from the
`oxish` package already in `qemu-maintained`; Git's package proof exercises
`ssh -o SendEnv=GIT_PROTOCOL -o BatchMode=yes -p PORT -G`; the `git_over_ssh`
fixture shows the exact `oxish-server` git-mode argv and `git-access` option
used here. The workstation profile has no SSH server (stage 1's `oxish-server`
login check needs the `oxish` package added there, or is recorded as a stage-2b
gap on the workstation disk).

## Stage-2 check list and mapping to N6-F-UNIT-005 gates

Receipt: `dev/n6/vm/receipts/laputa-stage2a-qemu-maintained.txt` (stage 2a);
`dev/n6/vm/receipts/laputa-workstation-stage2-x86_64.txt` (stage 2b x86_64,
passed 2026-12-29); `laputa-workstation-stage2.txt` for an aarch64
workstation disk (blocked laputa-side).
Every line is `XNET_CHECK <id> PASS|FAIL|UNSUPPORTED [boot=<n>] <fields>`;
`XNET_EVENT`/`XNET_MARKER`/`XNET_SETUP_OK` lines are copied too. A skipped
check is never counted as PASS.

| Gate | Check ids | PASS criteria |
| --- | --- | --- |
| (a) packaged + xinit supervision | `package`, `peer-package`, `join`, `daemon-sync`, `peer-daemon-sync`, `daemon-persist`, `peer-daemon-persist` | `/usr/lib/xnet/{bin/xsh,bin/xnet-adapter,src/node/daemon.xsh}` and `/usr/lib/xinit/services/xnet.xsh` present (installed digests recorded), `/etc/xnet` 0755 and `/var/lib/xnet` 0700 dirs; enrollment via the packaged `agent.xsh`; `daemon.status.json` running, generation>=1, peers>=1 with pid == `xinit status xnet` pid, cgroup `/xinit/xnet`, cmdline `/usr/lib/xnet/src/node/daemon.xsh --agent /etc/xnet/agent.json`, `install=packaged` (or explicitly `provisional-lab`). No proof-hook daemon start, no daemon spawn by the drill |
| (b) narrow firewall | `firewall-narrow` | `/etc/nftables.conf` (digest recorded) has input policy drop, forward drop, output accept, `tcp dport 22 accept`, `iifname "wg0" accept`, `udp dport 52840-52903 accept`; no accept-all input; the drill never writes the file |
| (c) enrolment persisted across reboot | `state-preserved`, `peer-state-preserved`, `enrollment-persist`, boot-2 `daemon-persist`, `dataplane`, `ssh`, `git-*` | boot 2 (same qcow2 overlay): invitation absent, agent.json keys present, `/var/lib/xnet/map.bin` and `daemon.status.json` preserved, xinit-supervised daemon running and synced without any enrollment this boot, UDP/TCP echo, SSH beta->alpha and Git clone/push/clone round trip all pass; `enrollment-persist` PASS only when all four hold |
| (d) SSH + Git over xnet on the installed profile | 2a: `ssh` (both boots), `peer-git-server` (both boots), `git-clone-over-xnet`, `git-push-over-xnet`, `git-clone-roundtrip` (both boots). 2b (`qemu-workstation`): `ssh-out`, `git-clone-over-xnet`, `git-push-over-xnet`, `git-clone-roundtrip` on alpha (both boots), `peer-ssh-server`, `peer-git-server` on beta | 2a: SSH into alpha's mesh address with the pinned oxish host-key fingerprint; Git over `ssh://git@100.64.0.2:2222/app.git` via `/usr/bin/ssh` with beta's host key pinned via fingerprint over the LAN; marker file round-trip sha256 matches. 2b: alpha (workstation, no oxish server) runs `/usr/bin/ssh` and `git` OUT to beta 100.64.0.2 over the mesh (login `ssh-out` port 22 as `netlab`, Git port 2222 as `git`); beta runs the lab-staged x86_64 `oxish-server`; same host-key pinning via served fingerprint in known_hosts and marker sha256 round trip |
| (e) workstation desktop session (stage 2b only) | `desktop-session` (alpha and beta, both boots); host `host-workstation-proof` | `tinyland` compositor + bar as uid 1000 in `/xinit/tinyland`, `/run/user/1000/tinyland-wayland-0.sock` and `wayland-0` present, Tinyland control-socket state with >=1 window (Ghostty, tile, 1280x800); on alpha boot 1 laputa's `qemu-workstation-proof.xsh` prints `LAPUTA_WORKSTATION_READY`, the host types `LAPUTA!` over the monitor, and the proof ends `LAPUTA_WORKSTATION_OK` (host summary `READY=1 OK=1 FAILED=0`) |

Also recorded on alpha boot 1: `boot` (kernel + built-in WireGuard),
`net` (eth0 slirp DHCP, eth1 static lab address), `direct-path`,
`dataplane` (UDP 9821 / TCP 9822 echo over the mesh), `roam-fallback`,
`relay-recovery`, `roam-recover`, `suspend-resume` (host `stop`/`cont` 6 s),
`dns` (mesh answer + split forward with `upstream_hits=1 mesh_leaks=0`),
`idle-memory` (daemon PSS/RSS against the 5,120 kB target, recorded honestly),
plus host `zero-plaintext-host` on the alpha LAN NIC capture for each boot
(marker absent from the underlay pcap). Beta records `peer-echo-servers`,
`peer-path`, `peer-git-server`, `ssh`, and `diag` lines (WG state, logs).

## Host driver (`dev/n6/vm/run.sh lab2-*`)

New functions only in `dev/n6/vm/run.sh`; stage-1 `lab-*` functions and their
behaviour are unchanged.

```sh
sh dev/n6/vm/run.sh lab2-stage   # stage lab certs/configs/invites/ssh key + proof disks
sh dev/n6/vm/run.sh lab2-run     # boot over qcow2 overlays, drive events, reboot, receipt
sh dev/n6/vm/run.sh lab2-all     # stage then run
sh dev/n6/vm/run.sh lab2-status | lab2-stop
```

Inputs (env): `XNET_VM_DISK` (default
`$LAPUTA/target/laputa-installer-$XNET_VM_ARCH-qemu/laputa-target.img`),
`XNET_VM_KERNEL` (default `$LAPUTA/target/laputa/$XNET_VM_PROFILE/current/vmlinuz`,
the profile bundle kernel; on x86_64 the installed ESP EFI bundle is what
actually loads the kernel, the file is checked and hashed for the receipt),
`XNET_VM_PROFILE` (`qemu-maintained` stage 2a default; `qemu-workstation`
stage 2b), `XNET_VM_ARCH` (default aarch64 for `qemu-maintained`, x86_64 for
`qemu-workstation`), `XNET_VM_HOST` (`local` default, or `threadripper`:
`sh dev/n6/vm/run.sh lab2-*` on sentry stages `dev/n6/vm/run.sh`, `guest/`,
`src/`, the lab tool XSH sources and the pinned x86_64 `xsh` under
`/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-vm-2b/stage` on
threadripper, runs the lab there with `XNET_VM_WORK`, and copies the receipt
back; artifacts stay under `.work/tmp/`, never `$HOME`), `XNET_LAPUTA_DIR`,
`XNET_VM_WORK` (default `<repo>/.work/tmp/n6-vm`; lab under `lab2/`, run under
`run2/`), `XNET_VM_RECEIPT`, `XNET_VM_TIMEOUT` (default 1200 s), `XNET_VM_ADAPTER` /
`XNET_VM_XSH_AARCH64` (provisional-lab payload only), `XNET_VM_LAB_INSTALL`
(`auto` default: stage provisional payload if both binaries exist; `packaged`
to forbid it; `provisional` to require it), `XNET_VM_LAN_PORT`, `XNET_VM_MEMORY`
(default 1536M; `qemu-workstation` 4G, the profile bundle value),
`XNET_VM_SMP` (default 2; `qemu-workstation` 4), `XNET_VM_DISK_FORMAT` (`raw`),
`XNET_VM_FIRMWARE_DIR` (`/usr/share/qemu` on x86_64, `edk2-x86_64-code.fd` and
`edk2-i386-vars.fd`), `XNET_QEMU_X86_64`, `XNET_VM_LAUNCHER` (default
`smolrunners-launcher`; used on `threadripper` with `--memory-max
$XNET_VM_MEMORY_MAX`), `XNET_VM_MEMORY_MAX` (default 5500M per VM on the
threadripper launcher; the shared 32G experimental tree refused 2x12G),
`XNET_QEMU_DISPLAY` (`egl-headless` default on x86_64), `XNET_VM_XNET_PKG`
(the image xnet package artifact id recorded as `xnet-pin=` in the receipt
header), `XNET_VM_OXISH_ARCHIVE` (optional pre-fetched x86_64 oxish release
archive; otherwise fetched and sha256-checked against `b051a4da…`),
`XNET_VM_DISK_SHA256` (recorded instead of hashing a 19.9 GB disk again).

`lab2-stage` writes host lab configs under `lab2/`: dev-only openssl CA and
leaf certs, controller config (10.0.2.2:8443, registry SQLite), relay config
(10.0.2.2:1443, endpoints 10.99.1.11/12:52840), allow-all policy, alpha/beta
invitations, host lab SSH keypair. Per role it builds an ext4 proof disk
(`lab2/proof-<role>.img`) with: `setup.xsh` (the stage-2 setup), `payload/`
(`lab.env`, `config/agent.json` with `/usr/lib/xnet/bin/xnet-adapter` and
`/var/lib/xnet`, `invite.bin`, `certs/ca.pem`, `ssh/id_ed25519`,
`guest/*.xsh`, `tools/{probe,dns_client,dns_stub}`, and optionally
`package/{xsh,xnet-adapter,src}` for the provisional fallback). Boot cmdline:
`console=ttyAMA0 root=PARTLABEL=LAPUTA_ROOT rootfstype=ext4 rootwait
rootdelay=2 rw init=/init LAPUTA_PROOF_DISK=/dev/vda
LAPUTA_PROOF_PROGRAM=stage2-drill.xsh` (the proof disk enumerates as `/dev/vda`
and the installed disk as `/dev/vdb` on this aarch64 machine, as in stage 1).

Worked example once the updated image is built (laputa worktree
`feat/xnet-stage2`; put Homebrew's `qemu-system-aarch64` on `PATH` on macOS;
the default receipt is `dev/n6/vm/receipts/laputa-stage2a-qemu-maintained.txt`
for `qemu-maintained` and `laputa-workstation-stage2.txt` for
`qemu-workstation`):

```sh
export PATH="/opt/homebrew/bin:$PATH"
export XNET_LAPUTA_DIR="$HOME/repos/laputa-systems/laputa/.work/wt/xnet-stage2"
export XNET_VM_LAPUTA_COMMIT="$(git -C "$XNET_LAPUTA_DIR" rev-parse HEAD)"
sh dev/n6/vm/run.sh lab2-stage
sh dev/n6/vm/run.sh lab2-run
```

Override `XNET_VM_DISK` / `XNET_VM_KERNEL` when the installer image and
profile kernel land elsewhere (and `XNET_VM_DISK_SOURCE` to record the
original image path when `XNET_VM_DISK` is a local copy; the receipt records
both and the disk SHA-256); `XNET_VM_WORK` moves the lab/run scratch; the
sentry host holds no VM boots outside the agreed window. `lab2-run` calls the
staging step itself every run, so the controller registry, lab certs, the
single-use invitations and the proof disks are always fresh (a consumed
invitation is never reused); the qcow2 overlays are created fresh at the start
of the run and reused only across the boot 1 -> boot 2 reboot inside that
run.

**x86_64 workstation (stage 2b) driver path.** With
`XNET_VM_PROFILE=qemu-workstation XNET_VM_ARCH=x86_64` the same `lab2-*`
functions boot OVMF firmware (`-M q35,accel=kvm -vga none -cpu host -smp 4 -m 4G`,
`-drive if=pflash` code read-only + vars `snapshot=on`, SMBIOS OEM
`laputa.cmdline-extra=LAPUTA_WORKSTATION_PROOF=1 LAPUTA_PROOF_DISK=/dev/vdb
LAPUTA_PROOF_PROGRAM=stage2-drill.xsh`), the root overlay and proof disk on
`virtio-blk-pci` (`bootindex=0` on the root; the proof disk enumerates as
`/dev/vdb`), both NICs (`user` + socket LAN) and `filter-dump` on alpha,
`virtio-gpu-pci` + `virtio-gpu-gl-pci,venus=on,blob=on,hostmem=256M`,
`-display egl-headless`, `virtio-sound-pci` WAV, virtio keyboard/tablet/mouse,
`-serial file:` and a QEMU monitor socket. When the monitor sees
`LAPUTA_WORKSTATION_READY` in alpha's console it types `LAPUTA!` (`sendkey`
caps_lock l a p u t a caps_lock shift-1 ret) so laputa's proof reaches
`LAPUTA_WORKSTATION_OK`; the receipt records the host `host-workstation-proof`
counts and `desktop_session=exercised|failed|missing`. `lab2-stage` for
`qemu-workstation` fetches the pinned x86_64 oxish 0.2.0 release archive
(sha256 checked) and stages `oxish-keygen` on alpha and
`oxish-server`/`oxish-keygen`/`oxish-session` on beta to `/tmp/xnet-lab/bin`
(plus laputa's `guest/qemu-workstation-proof.xsh` as `guest/workstation-proof.xsh`
when the laputa tree has it; `stage2-setup.xsh` installs it to
`/usr/lib/laputa/qemu-workstation-proof.xsh` when present). On threadripper
the driver runs QEMU inside `doas smolrunners-launcher --cgroup
/sys/fs/cgroup/experimental/qualification/xnet-2b-<role>-<boot> --memory-max
5500M -- …` (`XNET_VM_LAUNCHER=none` or `XNET_VM_HOST=local` runs QEMU
directly).

`lab2-run` creates fresh overlays
(`qemu-img create -q -f qcow2 -F raw -b $DISK run2/overlay-<role>.qcow2`),
starts the host controller and relay, boots alpha (`-netdev socket,...,listen`
on the LAN port; `-object filter-dump` on `net1` -> `alpha-underlay.pcap`) and
beta (`connect`), both with `-drive if=none,id=root,format=qcow2,file=<overlay>`
and the proof disk read-only on `/dev/vda`. It drives the stage-1 event protocol
from the serial logs (`flap-ready` -> `set_link nic1 off`,
`relay-restart-request` -> stop/start relay, `link-restore-request` ->
`set_link nic1 on`, `suspend-request` -> `stop`, 6 s, `cont`) and handles
`reboot-request`: waits for both roles, quits both QEMU processes, waits for
exit, relaunches both on the **same overlays** with new console logs
(`console-<role>-boot2.log`, `alpha-underlay-boot2.pcap`) and waits for
`XNET_EVENT boot-start boot=2`. It finishes when alpha prints
`XNET_GUEST_CHECKS_DONE` (or a boot-1 failure/`FAILED`/timeout), waits for
beta's summary, quits, stops the lab services and writes the receipt with both
boots' `XNET_`/`LAPUTA_`/`wireguard:`/`xinit-` lines, the setup lines
(`XNET_SETUP_OK ... install=...`), the host zero-plaintext checks for both pcaps
and a summary (`alpha_pass/fail/unsupported`, `beta_pass/fail/unsupported`,
per-boot counts, install mode).

## Open questions for laputa (`b1cd17bf`)

Surveyed while preparing this lane (read-only, branch `feat/xnet-stage2`):
`packages/xnet/{PKGBUILD,service,proof}.xsh`, `packages/crabtables/nftables.conf`
diff (`iifname "wg0" accept` + `udp dport 52840-52903 accept`), profiles
(`qemu-maintained` adds `oxish-client`, `git`, `xnet`; `qemu-workstation` adds
`xnet`, `crabtables`) and `docs/XNET.md`. Already satisfied by that recipe: the
argv, `env: {XSH_MODULE_PATH: "/usr/lib/xnet/src"}`, `need: ["firewall","net"]`,
restart policy, the two nftables rules, and `/etc/xnet` + `/var/lib/xnet`
(root 0700) dirs.

1. The unit's `confine.read` is `["/usr", "/etc", "/proc", "/var/lib/xnet"]`
   and `confine.write` is `["/etc/xnet", "/var/lib/xnet", "/run/xnet"]`.
   **`/var/lib/laputa/trust` is missing from `confine.read`**: XSH TLS reads
   `/etc/laputa/trust-policy`, a symlink to
   `/var/lib/laputa/trust/active/trust-policy`, so the confined daemon's TLS
   handshake fails with `Permission denied (os error 13)` (observed in the
   first stage-2a run, 2026-12-29T05:0xZ, daemon log line
   `kind=sync outcome=error … /etc/laputa/trust-policy: Permission denied`).
   Please add `/var/lib/laputa/trust` to `confine.read` (or ship a regular
   file). The lab currently regularizes the symlink on the overlay as step 4b
   so the package/unit build can be qualified meanwhile. Also confirm the
   confined daemon can read `/run/xnet/reload` (the drill uses
   `xinit restart xnet`, not the reload file).
2. `packages/xnet/PKGBUILD.xsh` pins the adapter from
   `xnet/releases/download/release-d910aac/xnet-adapter-ARCH-linux-musl` with
   the **same** sha256 `edcf9abf5e46766ea87b0f08a6e282ab190f6c55f8a3e6166537f49fc76fd1a4`
   for `aarch64` and `x86_64`, and that object was not yet in the sentry
   source cache at 04:25Z (the xnet source archive `a1519085…` was). Confirm the
   release asset exists per arch with its own digest; otherwise the image
   build / package fetch fails at `xnet`.
3. Share the built image and kernel paths and the laputa commit/digest to pin
   in the receipt (`XNET_VM_LAPUTA_COMMIT`, `XNET_VM_DISK`, `XNET_VM_KERNEL`).
   Also confirm the image's `/etc/nftables.conf` is the updated crabtables
   ruleset (rule text matches the `firewall-narrow` check) and that the proof
   hook `04-workstation-proof.boot` is present on the CI-installed disk (as in
   stage 1).
4. `qemu-workstation` still composes no `oxish` package (no SSH server) and the
   desktop session is blocked on aarch64; confirm the stage-2b workstation SSH
   server gap is recorded rather than blocking stage 2a.

## xnet follow-ups found by the stage-2 run

- **Daemon probe RTT is measured at tick granularity.** The daemon writes the
  probe challenge on one tick and reads the answer on the next, so the measured
  RTT is roughly the tick interval; `contracts.path.DIRECT_RTT_MS = 300`, so a
  `--tick-ms 500` daemon never upgrades to direct even when the answer arrives
  in ~5 ms (`daemon-event kind=probe … outcome=answered rtt_ms=530..590`). The
  packaged unit runs `--tick-ms 200` (as stage 1 and `n3-daemon` did) and
  upgrades in ~1–2 s. A proper fix is to schedule probe rounds inside the tick
  budget or measure RTT from the socket receive time, so the daemon default
  (500 ms) also reaches direct; tracked as a daemon follow-up
  (`docs/n6-daemon.md` gaps).
- **Confinement read list for a spawned adapter must include `/dev/null`**:
  the daemon spawns `xnet-adapter` detached with stdin redirected to
  `/dev/null`; xsh's `posix_spawn` opens `/dev/null` in the Landlock-confined
  child, and a unit whose `confine.read` omits `/dev/null` fails the spawn with
  `permission denied` (`daemon-event kind=adapter-error … outcome=spawn-failed`).
  The rebuilt unit includes it.
- **Git server user**: `oxish-server` Git mode refuses to run as root by
  design (`Server::new`: "refusing to run as root; use a dedicated unprivileged
  Git account"); a packaged lab must run the Git server as an unprivileged
  account, not as root.

## Residuals and unverified items

- Stage 2b x86_64 `qemu-workstation` passed (receipt
  `dev/n6/vm/receipts/laputa-workstation-stage2-x86_64.txt`,
  `desktop_session=exercised`). The aarch64 `qemu-workstation` desktop image
  is still blocked laputa-side (chromium/play x86_64-only, epsh aarch64 link)
  and is a recorded limitation, not a stage-2 gate: stage 2a's headless
  aarch64 receipt records `profile=qemu-maintained stage=2a
  desktop_session=not-exercised`.
- `qemu-workstation` omits `laputa-net-ipv6` while `laputa-net` turns IPv6
  off; the lab enables IPv6 at runtime (sysctl) on the disposable overlay.
  laputa should compose `laputa-net-ipv6` into `qemu-developer`/
  `qemu-workstation` (their firewall `crabtables` already admits the mesh
  interface).
- The installed workstation image has no `oxish` server; stage 2b's SSH/Git
  peer runs lab-staged `oxish-server`/`oxish-keygen`/`oxish-session` from the
  pinned ssh-build release on a second workstation VM. A real workstation
  acting as an SSH server would need the `oxish` package in the profile.
- `smolrunners-launcher` admission in the shared 32G experimental cgroup tree
  refused two 12G VMs; each 4G guest runs in a 5500M budget
  (`XNET_VM_MEMORY_MAX`). `-m 12G` for `qemu-workstation` hung this kernel in
  early boot on threadripper, so the lab uses the profile bundle's 4G.
- The packaged unit's `confine.read` does not cover the trust-policy symlink
  target `/var/lib/laputa/trust/active/trust-policy`; the lab regularizes
  `/etc/laputa/trust-policy` on the disposable overlay (step 4b). laputa should
  add `/var/lib/laputa/trust` to the unit's read list so no lab step is
  needed.
- No `nft` binary in the image: the narrow ruleset is verified by read-only
  file inspection, not by kernel table readback (same limitation as the
  firewall module's `status` readback).
- Idle daemon memory stays over the 5 MiB target (interpreted XSH runtime
  floor; routed to `N6-B-UNIT-002`), recorded as `status=over`.
- Beta is a second VM from the same disk image; the controller and relay are
  host-loopback labs behind slirp; all mutual traffic stays on the socket
  netdev LAN or the mesh.
- The provisional-lab fallback is a lab simulation of the package layout
  (lab-written unit, staged payload); a receipt with `install=provisional-lab`
  is not the packaged closure and must not be reported as such.
- If the image's `git`/`oxish-client`/package files are missing, the drill
  records `UNSUPPORTED`/`FAIL` with the exact reason instead of a pass.
