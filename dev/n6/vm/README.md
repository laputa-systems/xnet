# N6-F-UNIT-003 — installed Laputa Desktop VM integration

The revised installed-package drills use `/usr/bin/xsh`. For stage 2 set
`XNET_VM_XSH_SHA256` to the system executable digest from the verified seed
used to build the image. For rollback set `XNET_VM_ROLLBACK_GEN1_XSH_SHA256`
and `XNET_VM_ROLLBACK_GEN2_XSH_SHA256` to the corresponding verified seed
executable digests for the two generations. The drills check the digest and
the supervised daemon's executable on each boot. A seed manifest alone does not
prove which seed built an image; establish that separately from its build.
The revised package still requires installed-image qualification. Workstation
qualification remains pending the Workstation package integration in Laputa
#286; maintained-profile results do not qualify Workstation. The records below
describe earlier images and retain their original evidence.

Design and harness skeleton for running xnet in a real installed VM (not the
netns harness). Case `N6-F-UNIT-003` from
[docs/n5-n6-plan.md](../../../docs/n5-n6-plan.md) section 2.

**State of this lane (2026-12-29):** stage 1 ran. The installed aarch64
`qemu-maintained` disk from Laputa `4b677fcc` + `2b43cfec` (kernel 7.2.15 with
built-in WireGuard 1.0.0) boots under QEMU/HVF on sentry with the xnet proof
drill and the two-guest lab (`dev/n6/vm/run.sh lab-stage|lab-run|lab-all`):
alpha is the installed node, beta a lab peer from the same disk, the host runs
the scratch controller and relay on loopback (reachable at 10.0.2.2 through
slirp). See [Stage-1 lab run record](#stage-1-lab-run-record) for what the
drill exercises and the lab-only steps it needs. The design below is kept as
written (the original skeleton scripts `guest-checks.sh` were replaced by the
XSH guest drill in `dev/n6/vm/guest/`).

**Stage 2 (2026-12-29):** packaged-xnet qualification `N6-F-UNIT-005` passed
on both images — **stage 2a** headless aarch64 `qemu-maintained` (receipt
`receipts/laputa-stage2a-qemu-maintained.txt`, `sh dev/n6/vm/run.sh
lab2-stage|lab2-run|lab2-all`, documented in `docs/n6-stage2.md`) and **stage
2b** x86_64 `qemu-workstation` desktop (receipt
`receipts/laputa-workstation-stage2-x86_64.txt`,
`XNET_VM_PROFILE=qemu-workstation XNET_VM_ARCH=x86_64 XNET_VM_HOST=threadripper
sh dev/n6/vm/run.sh lab2-all`; OVMF boot, KVM+virgl, desktop session
exercised with `LAPUTA_WORKSTATION_READY`/`OK`, SSH/Git out to a lab-staged
x86_64 `oxish-server` on beta, IPv6 sysctl enabled by the lab because
`qemu-workstation` omits `laputa-net-ipv6`).

**Rollback (2026-12-29):** `N6-F-UNIT-002` installed-VM generation rollback
(`sh dev/n6/vm/run.sh lab3-run`, receipt
`dev/n6/consumers/receipts/laputa-vm-rollback.txt`) passes on the x86_64
`qemu-workstation` installed disk with laputa's generation enabler (laputa
`354b1774`, PR laputa#300 `64c2ae9a`): one alpha VM boots six times (A–F) over
one qcow2 overlay and one persistent OVMF vars file with the gen-2 bundle
read-only on `/dev/vdc` and beta as a stable gen-1 peer VM — gen-1 `fffb5cae…`
(xnet 0.1.0-1 daemon `835038f9…`) activate → gen-2 `969e0c66…` (xnet 0.1.0-2
daemon `6fa2a9df…`) candidate attempt 1 unconfirmed → `LAPUTA_GENERATION_FELL_BACK`
→ re-activate → `confirm,rollback` attempt 2 → `confirm` attempt 3, with
73 PASS / 0 FAIL drill checks and 7/7 host marker checks. The daemon pin
follows the running generation's `/usr`, xinit supervises `xnet`, sync shows
generation 2 peers 1 path direct, UDP+TCP echo works and boots B–F keep the
enrollment (`enrolled_this_boot=no invite_absent=yes state_preserved=yes`).
`XNET_VM_PROFILE=qemu-maintained` runs the same drill on the qemu-maintained
x86_64 rollback pair (receipt
`dev/n6/consumers/receipts/laputa-vm-rollback-maintained.txt`).

Boundaries (unchanged): lab-only; no production defaults; scripted providers
only; no live host enrollment/routes/DNS; no public Tailnet auth; no usr
admission bypass; consumer repositories are read-only from this lane.

## Files

| Path | Purpose |
| --- | --- |
| `dev/n6/vm/README.md` | this design |
| `dev/n6/vm/run.sh` | host-side QEMU driver: the original single-VM `plan`/`run`/`monitor` skeleton plus the stage-1 two-guest lab (`lab-stage`, `lab-run`, `lab-all`, `lab-status`, `lab-stop`) |
| `dev/n6/vm/guest/setup.xsh` | proof-disk setup run as root by the Laputa CI hook: copies the payload to `/tmp/xnet-lab`, installs the drill to `/usr/lib/laputa/xnet-drill.xsh` |
| `dev/n6/vm/guest/xnet-drill.xsh` | in-guest XSH drill (alpha and beta roles): boot, net, enroll, daemon sync, direct path, dataplane, roaming fallback, relay restart recovery, link restore, suspend/resume, DNS, idle memory, SSH; emits `XNET_EVENT` / `XNET_CHECK` lines on the serial console |
| `dev/n6/vm/guest/{labnet,echo-servers,lan-serve,ssh-check,wgprobe,wgdiag}.xsh` | guest helpers: static LAN address over rtnetlink, echo servers, LAN file server for markers/fingerprints, native XSH SSH round trip, kernel WireGuard readback |
| `dev/n6/vm/guest-checks.sh` | original in-guest checks skeleton (POSIX sh; superseded by the XSH drill, kept for the design record) |
| `dev/n6/vm/receipts/laputa-desktop-vm.txt` | stage-1 qualification receipt written by `lab-run` |
| `dev/n6/vm/receipts/laputa-workstation-stage2-x86_64.txt` | stage-2b qualification receipt (`qemu-workstation` x86_64, threadripper KVM+virgl, desktop session exercised, `install=packaged`) written by `lab2-run` through the remote `XNET_VM_HOST=threadripper` wrapper (staged under `.work/tmp/n6-vm-2b/` there) |
| `dev/n6/vm/guest/{stage2-setup,stage2-drill,lan-serve-udp,digest}.xsh` | stage-2 guest setup and drill (N6-F-UNIT-005): packaged xnet under the image `xinit` service, narrow firewall read-only check, enrolment persisted across a quit/relaunch reboot on the same qcow2 overlays, SSH and Git over the mesh; lab markers over UDP 52850-52857. Profile-aware via `lab.env` (`XNET_PROFILE`, `XNET_ARCH`): `qemu-workstation` adds `desktop-session` (tinyland compositor/bar in `/xinit/tinyland`, `/run/user/1000/tinyland-wayland-0.sock` + `wayland-0`, Tinyland control-socket window list), starts laputa's staged `qemu-workstation-proof.xsh` on boot 1, and flips SSH/Git: alpha runs `ssh-out` (oxish-client `/usr/bin/ssh`) and `git` out to beta over the mesh while beta runs lab-staged x86_64 `oxish-server` (login 22 as root, Git 2222 as `laputa`) and serves its host-key fingerprint; `stage2-setup.xsh` sets `disable_ipv6=0` in the disposable overlay (laputa-net ships 1; `qemu-workstation` omits `laputa-net-ipv6`) and installs the optional staged proof |
| `docs/n6-stage2.md`, `dev/n6/vm/NFTABLES-xnet.md` | stage-2 contract (package layout, xinit argv, narrow nftables rules, durable enrolment, Git over xnet) and the narrow-rules requirement record for laputa |
| `dev/n6/vm/guest/{rollback-setup,rollback-drill}.xsh` | generation rollback guest setup and drill (N6-F-UNIT-002): the setup (`/run/laputa-proof/setup.xsh`) stages the payload on tmpfs, writes `/etc/xnet/agent.json` + CA and the one-time invite on boot 1 only, keeps `/var/tmp/xnet-lab/boot` on the shared STATE partition, enables IPv6 at runtime and installs the drill to `/usr/lib/laputa/rollback-drill.xsh` (recording if it created the directory); the drill reads the boot index and the `LAPUTA_GENERATION_PROOF` action from `/proc/cmdline`, runs `/usr/bin/laputa-generation status` and checks the expected running/current/fallback/pending/failed record per boot, the packaged xnet daemon pin of the running generation (`835038f9…` gen-1 vs `6fa2a9df…` gen-2), xinit supervision, controller sync (generation 2 peers 1), direct path, UDP+TCP echo and enrollment persistence on boots B–F, then removes its own `/usr` copy (and the directory it created) so laputa's saved-file check passes at the next activate/rollback |
| `dev/n6/vm/run.sh` `lab3-stage`/`lab3-run`/`lab3-all`/`lab3-status`/`lab3-stop` | generation rollback host driver (N6-F-UNIT-002): verifies the gen-1 disk and gen-2 bundle digests (cached by size/mtime), stages lab certs/configs/invites and proof disks, boots alpha A–F over one qcow2 overlay with a persistent OVMF vars file (no `snapshot=on`), proof disk `/dev/vdb` and bundle read-only `/dev/vdc`, SMBIOS `laputa.cmdline-extra` with `LAPUTA_GENERATION_BUNDLE_DISK=/dev/vdc` and the boot's `LAPUTA_GENERATION_PROOF` action (a comma is doubled for QEMU's `-smbios` parser on boot E), and keeps beta as a stable gen-1 peer over a connectionless QEMU `dgram` LAN (survives alpha quit/relaunch); under `XNET_VM_HOST=threadripper` it stages to `.work/tmp/n6-vm-rollback/` there, probes `doas smolrunners-launcher --memory-max 5500M` admission (falls back to direct QEMU with the refusal recorded), and copies the receipt back |
| `dev/n6/consumers/receipts/laputa-vm-rollback.txt` | installed-VM generation rollback receipt (N6-F-UNIT-002): qemu-workstation x86_64, six boots A–F, header (gen ids, disk/bundle sha256, daemon pins), per-boot console lines (`XNET_CHECK`, `LAPUTA_GENERATION_*`, status lines), host marker checks and per-boot summary; `dev/n6/consumers/receipts/laputa-vm-rollback-maintained.txt` is the same drill on the qemu-maintained x86_64 rollback pair (gen-1 `fc107de3…` disk `46f9be72…` 3,800,039,424 B, gen-2 `a9bbdaa9…` bundle `8da3d731…` 580,911,104 B; 73 PASS / 0 FAIL + 7/7 host checks, 1536M guest) |
| `dev/n6/vm/run.sh` `lab2-stage`/`lab2-run`/`lab2-all`/`lab2-status`/`lab2-stop` | stage-2 host driver (fresh invitations per run, qcow2 overlays, reboot via quit/relaunch on the same overlays, receipt `receipts/laputa-stage2a-*.txt`; `qemu-workstation` + `XNET_VM_ARCH=x86_64` builds the OVMF firmware + q35/KVM + virgl/venus + VirtioSnd argv, types `LAPUTA!` at `LAPUTA_WORKSTATION_READY`, fetches/stages the pinned x86_64 oxish 0.2.0 release for beta, and `XNET_VM_HOST=threadripper` stages the driver/pin to `.work/tmp/n6-vm-2b/` there, runs QEMU under `doas smolrunners-launcher … --memory-max 5500M` and copies the receipt back) |
| `dev/n6/vm/receipts/probe-*.txt` | non-qualification probe logs (e.g. an image availability probe) |

## Blocker: Laputa kernel has no WireGuard

xnet's Linux node needs the kernel WireGuard module and its generic netlink
API: `src/platform/linux/wg.xsh` (`WG_CMD_SET_DEVICE`/`WG_CMD_GET_DEVICE`),
`src/node/agent.xsh` reconciles `wg0` through it, and the netns harnesses
assert `/sys/module/wireguard` (`tests/netns/n2.sh:n2 require_tools_base`).
xnet has no Linux userspace WireGuard backend (`docs/n1-implementation.md`,
`docs/backend-decision.md`; the adapter forwards opaque datagrams to kernel
WireGuard on a loopback peer endpoint).

Laputa's kernel is monolithic and has WireGuard disabled, on both
architectures, at laputa `64cb803d538db786add962f7f629fa6a1b4f784d`:

| File | Line | Setting |
| --- | --- | --- |
| `packages/linux/files/config/x86_64/base-x86_64.fragment` | 1944 | `# CONFIG_WIREGUARD is not set` |
| `packages/linux/files/config/x86_64/base-x86_64.fragment` | 878 | `# CONFIG_MODULES is not set` |
| `packages/linux/files/config/aarch64/base-aarch64.fragment` | 1684 | `# CONFIG_WIREGUARD is not set` |
| `packages/linux/files/config/aarch64/base-aarch64.fragment` | 761 | `# CONFIG_MODULES is not set` |

What the kernel does have (same files): `CONFIG_NF_TABLES=y`,
`CONFIG_NF_TABLES_INET=y`, `CONFIG_NF_TABLES_IPV4=y`,
`CONFIG_NF_TABLES_IPV6=y`, `CONFIG_TUN=y`, `CONFIG_VETH=y`, `CONFIG_IPV6=y`
— so the firewall, tun and routing parts of xnet are satisfied; only
WireGuard is missing (and with `CONFIG_MODULES` off it cannot be a module
package either).

**Consequence:** a stock installed Laputa system (any profile) cannot run the
xnet node today. A guest run against an unmodified image must fail at the
first kernel check (`XNET_CHECK boot-wireguard ... FAIL`) and count as a
blocker witness, not a qualification.

**Needed from laputa (via the CoS; no laputa edits from this lane):** set
`CONFIG_WIREGUARD=y` in both base fragments (both arches), rebuild the
`linux` package, the `qemu-maintained` and `qemu-workstation` profiles and the
installer target (`make installer-qemu-test`), and record the new kernel
digest and Laputa commit. **Patch prepared for the owner: [laputa-systems/laputa#282](https://github.com/laputa-systems/laputa/pull/282)** (branch `feat/kernel-wireguard` at `cbc019de`, based on laputa origin/master `0ea4ceef`; two-line diff `# CONFIG_WIREGUARD is not set` → `CONFIG_WIREGUARD=y` in `packages/linux/files/config/{x86_64/base-x86_64,aarch64/base-aarch64}.fragment`; prerequisites `CONFIG_NET=y`, `CONFIG_INET=y`, `CONFIG_NETDEVICES=y` verified present in both fragments; not built here — kernel/profile/image rebuild follows the merge in a laputa build window). laputa PRs are owner-merged; no laputa captain thread exists. The `linux` package build is about 9 minutes per
kernel on the loaded 24-CPU host (`docs/INSTALLER.md`: 554 s for a world
rebuild), plus profile composition; this is a small change with a real build
cost.

## Upstream survey (read-only, 2026-12-28)

### Laputa

| Item | Value |
| --- | --- |
| Checkout on sentry | `/Users/josh/repos/laputa-systems/laputa`, `master` at `64cb803d538db786add962f7f629fa6a1b4f784d`; `origin/master` is 2 ahead (`0ea4ceef`); local `.out/host/aarch64/{xsh,xsht}` built (xsh `93f6b993…`), no `.cache`, no `target/`, `vmlib/` installed |
| Checkout on threadripper | `/home/josh/repos/laputa-systems/laputa` at `3fcf902e8bb5388e13692279a84b96e82e3eafee` (2026-12-26), has `.out/artifacts`, `.cache`, `target/`, `vmlib/`; this is another lane's tree — do not use without a laputa slot |
| QEMU | sentry (macOS arm64): QEMU 11.2.0 (`qemu-system-aarch64`, `qemu-system-x86_64`, `qemu-img`), HVF; threadripper (Linux x86_64, AMD Ryzen 9 9950X): QEMU 11.2.0, `/dev/kvm` usable, kernel 7.3.9 |
| Host load at survey | sentry 18 CPUs, load ≈ 35; threadripper 32 CPUs, load ≈ 60 (both shared and loaded; no build or measurement now) |
| Docker | sentry: ctrs docker (darwin/arm64, native `linux/arm64`); threadripper: docker 0.0.0 (ctrs) |
| Existing sentry images | `~/alpine/images/20261226T092037Z` is the boxes image (below), not a Laputa image; no `target/laputa-installer-*` on either host |

Installer harness facts (`Makefile`, `docs/INSTALLER.md`, `docs/QEMU.md`,
`docs/TINYLAND.md`, `system/qemu.xsh`, `system/installer_proof.xsh`,
`system/installed_boot.xsh`, `system/installed_drill.xsh`,
`guest/workstation-proof-hook.xsh`, `guest/workstation-proof-setup.xsh`,
`guest/installed-state-proof.xsh`):

- `INSTALLER_PROFILE ?= $(if $(filter aarch64,$(ARCH)),qemu-maintained,qemu-tinyland-ghostty)`;
  the desktop profile is `INSTALLER_PROFILE=qemu-workstation`
  (`profiles/qemu-workstation.xsh`: browser profile + `qemu-developer` +
  `tmux`, `e`, `fastermod`, `fz`, `gh`, `tinyland-launcher`, `wpa_supplicant`,
  `tzdata`).
- Profiles:
  - `qemu-maintained` (aarch64 default; headless server/CLI): `baselayout`,
    `ca-certificates`, `xsh`, `laputa-pm`, `xinit`, `oxish`, `crabtables`,
    `laputa-net`, `laputa-net-ipv6`, `ntpd-rs`, `laputa-syslog`,
    `laputa-diagnostics`, `laputa-timers`, `laputa-backup`, `rustic`,
    `xinfra`, `e2fsprogs`, `xfsprogs`, `laputa-efi-stub`. Has the owned SSH
    server (`oxish-server`, port 22, `xinit` service `oxish`; first-boot
    document fixture `tests/integration/fixtures/first-boot.document` creates
    operator `probe` with shell `/usr/bin/xsh-login`). No POSIX shell
    (`/usr/bin/sh` is `xshi`, disabled non-interactively), no git, no
    compiler, no doas binary (only `/etc/doas.conf` from baselayout).
  - `qemu-workstation` (x86_64 desktop, Tinyland desktop mode): 65 packages,
    image 3.11 GB, 2.48 GB used in rootfs, 4 GiB guest
    (`docs/TINYLAND.md` Workstation results 2026-12-23). Has `/usr/bin/sh` =
    `epsh` (POSIX sh), `git`, `oxish-client` (`/usr/bin/ssh` client,
    `oxish-scp`), `doas-rs`, `tinylang`/Tinyland session. **No SSH server**,
    and because `development: true` on the composed profile,
    `proof_first_boot()` returns null for `qemu-workstation` (no first-boot
    operator). The profile's guest proof (`qemu-workstation-proof.xsh`) is
    the Workstation drill, driven through Tinyland's control socket.
  - `qemu-developer` (x86_64, `development: true`, gets the first-boot
    document): `epsh`, `git`, `oxish-client`, `build-essential-native`,
    `rust-nightly`, `make`, `buildlib`, `jaq`; no SSH server, no doas.
- Targets: `installer-profile`, `installer-image`, `installer-qemu-test`
  (installs the CI medium onto a blank target disk, checks phases/receipt,
  boots the installed disk, leaves
  `target/laputa-installer-<arch>-qemu/laputa-target.img`, serial log
  `target/laputa-installer-<arch>-qemu/qemu-installer.log`, QEMU log
  `qemu-installer-qemu.log`, and the profile bundle under
  `target/laputa/<profile>/current/{vmlinuz,disk.img,generation.json}`).
  `installer-qemu-manual` is aarch64-only (interactive stdio serial).
- Install completeness proof (`docs/INSTALLER.md` "Install flow"): installer
  prints `LAPUTA_INSTALL_PHASE` lines, checks the generation receipt is
  byte-identical (`generation.json` SHA-256), grows the root with
  `resize2fs`, formats state with `xfs`, checks state tokens on the next
  boot, `LAPUTA_STATE_RESCUE` on damaged state, and `installer-qemu-test`
  emits `LAPUTA_INSTALLER_TIMING` and `LAPUTA_INSTALLER_CI_OK`. Warm
  `installer-qemu-test` took 97.4 s (24.7 s image build, 14.1 s install,
  30.0 s installed-disk ready, 27.4 s profile-disk ready) on 2026-12-19.
- Boot model: x86_64 firmware boot via OVMF (`edk2-x86_64-code.fd`,
  `edk2-i386-vars.fd`), machine `q35,accel=kvm -vga none -cpu host`; aarch64
  direct kernel boot (`-kernel vmlinuz -append "earlycon=pl011,mmio,0x09000000
  keep_bootcon console=ttyAMA0 … root=PARTLABEL=LAPUTA_ROOT … init=/init"`)
  and `virt,accel=hvf,highmem=on -cpu host`. x86_64 installer guest uses
  `pc,accel=kvm -cpu max`; installed disk and profile disk use `q35 -cpu host`.
  Serial console is `ttyS0` (x86_64) / `ttyAMA0` (aarch64); `-serial stdio`
  or `file:<log>`; QMP/QEMU monitor unix socket.
- The CI medium (`LAPUTA_INSTALLER_CI` defaults to `"1"`,
  `build-installer-image.xsh:625`) installs four boot hooks into the state
  disk's `/etc/rc.d` when `setup-laputa --ci` runs
  (`build-installer-image.xsh:580`, `installer/setup-laputa.xsh:444`):
  `01-installed-state-proof.boot`, `02-installed-generation-proof.boot`,
  `03-developer-proof.boot`, `04-workstation-proof.boot`
  (`guest/workstation-proof-hook.xsh`). So the disk left by
  `installer-qemu-test` carries the hooks; a manually installed disk without
  `--ci` does not.
- **Injection contract (`guest/workstation-proof-hook.xsh` + `system/qemu.xsh`
  `with_proof_disk`):** with `LAPUTA_PROOF_DISK=/dev/vdb` and
  `LAPUTA_PROOF_PROGRAM=<name>[,args]` on the kernel command line, the hook
  mounts the ext4 proof disk read-only at `/run/laputa-proof`, runs
  `/usr/bin/xsh /run/laputa-proof/setup.xsh` as root, then spawns
  `/usr/bin/xsh /usr/lib/laputa/<name> <args>` detached as root with stdout
  and stderr on `/dev/console`. Kernel words travel on `-append` (aarch64) or
  in the OVMF SMBIOS OEM string
  `-smbios type=11,value=laputa.cmdline-extra=<words>` (x86_64; the bundled
  EFI stub appends only `laputa.cmdline-extra=` words and drops the rest —
  do not use other words here). The installed disk is booted through a fresh
  `qemu-img` qcow2 overlay and a copy of the OVMF vars file so the disk stays
  as installed (`system/installed_boot.xsh`, `system/workstation_proof.xsh`).
  The alternate `LAPUTA_USER_DRILL=<dev>` mechanism
  (`guest/installed-state-proof.xsh`) runs `/usr/bin/xsh
  /run/laputa-drill/drill.xsh` as the unprivileged first home owner; it is
  useful for user-level probes but gives no root in `qemu-maintained`.
- Guest facts: user `laputa` (uid 1000, wheel, group `wheel` includes
  `laputa`) from baselayout; `--ci` install leaves `laputa` without a password
  and `/etc/doas.conf` as baselayout's (`permit nopass :wheel`); only when a
  desktop password is set does `installer/desktop_account.xsh` rewrite
  `/etc/doas.conf` to ask for it. `qemu-maintained`'s first-boot document
  creates operator `probe` (uid 1001, shell `/usr/bin/xsh-login`, which only
  runs `-c SOURCE` XSH, per `packages/xsh/xsh-login.xsh`). `qemu-maintained`
  has no `doas-rs` package (only baselayout's `/etc/doas.conf`), so the root
  path on stage 1 is the proof hook, not `doas`.
- The Workstation's own drills (`tests/integration/workstation_installed.xsh`,
  `workstation_guest.xsh`, `workstation_session.xsh`, `developer_ssh.xsh`,
  `usr_guest.xsh`) all boot copies of the `installer-qemu-test` disk with the
  proof disk or a read-only inputs disk; the proof disk's `setup.xsh` is
  replaced or renamed for the drill.
- **No POSIX shell in `qemu-maintained`:** `guest-checks.sh` is POSIX sh. To
  run it on `qemu-maintained`, the proof disk carries a static `epsh` binary
  (laputa `packages/epsh/PKGBUILD.xsh`: `usr/bin/epsh`, static musl,
  `-C target-feature=+crt-static`) and `setup.xsh`/`xnet-drill.xsh` invokes it
  as the sh interpreter. On `qemu-workstation` the installed `/usr/bin/sh`
  (epsh) can run it directly. `epsh` for the guest arch is not built on either
  host yet (laputa builds it in the package world); pinning its digest is a
  coordination item.
- **No `ip`/`wg`/`nft`/`tcpdump` in Laputa images** (Laputa uses its own
  network modules and `crabtables`; package roots list none of the netns
  harness tools). Guest-side route/interface evidence therefore uses
  `/proc/net/{route,dev,if_inet6}`, `agent.xsh status`, and the xnet XSH
  modules (run with the pinned xnet `xsh`), not shell tooling; a copied static
  `nft`/`tcpdump` is optional if a laputa package provides one, otherwise the
  firewall readback stays `unsupported` (as recorded in `docs/acceptance.md`
  for the firewall module's readback).
- `docs/QEMU.md`: `qemu-maintained` is the aarch64 profile proof target and
  `make installer-qemu-test ARCH=aarch64` passed under HVF on 2026-11-20;
  subsequent maintained drills are qualified on Linux x86_64 KVM. Workstation
  proofs are qualified on x86_64 KVM; aarch64 Workstation is "not shown".
- Host tidiness: the sentry laputa checkout is at `64cb803d` with `vmlib/`
  and `.out/host/aarch64`; any build needs a laputa slot and a pinned commit
  (the CoS has none yet; laputa PRs are merged by the owner). Do not build in
  someone else's checkout; use a laputa worktree granted by the CoS.

### boxes image (fallback)

| Item | Value |
| --- | --- |
| Repo | `/Users/josh/repos/boxes`, `main` at `4bab95ec34fcb95eb3da4512a168c9ebf73ef85b`; builder `image/image.xsh` (`lock|build|qualify`), `image/disk_archive.xsh`, `image/finish.sh`, `image/guests.xsh`, `image/bundle.xsh`; calls usr's `host/alpine/disk.sh` at pinned usr `1643f7c5d4fdfea12955bdf1bf1fb44ecffef9fb` |
| Existing image | `~/alpine/images/20261226T092037Z/` (`disk.tar.gz` 523,876,363 B, `manifest.json`): `arch=aarch64`, 8 GiB `disk.raw` (`disk_sha256=6a44fb7f…`), archive `66f7ad49…`, installer ISO `e3460308…`; built from boxes `e7a0e859…` and usr `5fcd02ac…` (a different usr commit than the builder pins now) |
| What it is | Alpine edge control-plane host (`usr/host/alpine/vm/disk.xsh`): `setup-alpine` on XFS with `linux-stable`, `openssh` (`SSHDOPTS=openssh`), `git`, `tmux`, `curl`, `chrony`, `tailscale`, `ncurses-terminfo`; user `josh` (uid 1000) with one `ssh-ed25519` authorized key injected by `finish.sh`; `/media/share` is a FAT share; serial console `ttyS0` getty; GCE-shaped IPv6/network hooks in `finish.sh` |
| Cost | Already built; no image build. Unpacking `disk.tar.gz` yields an 8 GiB `disk.raw` (313 GiB free on sentry; `tar -xzf` gzip of 8 GiB is a few minutes). Boot: aarch64 HVF only (native arch), no cross-arch |
| Caveats | **Not Laputa** (Alpine edge, no Laputa installer/state/desktop) and therefore supporting evidence only, never `N6-F-UNIT-003` Laputa qualification. **No root channel:** `finish.sh` writes only `/home/josh/.ssh/authorized_keys`; passwords are sealed off and the package list has no `doas`/`sudo`. Running the xnet node as root needs a root channel: either an offline edit of a copy of `disk.raw` on a Linux host (mount the XFS root partition in a privileged container, add a root key or a boot hook) or an image-interface change from boxes/usr (out of scope for this lane). Its kernel (`linux-stable`) should provide the `wireguard` module (`modprobe wireguard`; `/sys/module/wireguard` after boot) — verify on first boot, do not assume |
| Verdict | Fallback only; use it if a Laputa slot cannot be had for the kernel change, and label its checks as Alpine supporting evidence with the root-channel caveat recorded |

### usr (relayed by the CoS, folded in)

- usr has no xnet integration and ships no desktop image; `usr/host/alpine/`
  is only a post-install provisioner for stock Alpine edge (its own VM tests
  use `vm-x200.sh` QEMU TCG Penryn), **not an image recipe** — do not build
  the VM on it.
- usr admission does not apply in the VM (no usr in the guest is needed for
  the xnet client; only if usr host config were wanted, which is unrelated).
- XSH runtime for the xnet client in the guest: the fleet release
  `release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb` from xnet's
  `sources.lock.json`; `sh dev/acquire` fetches into
  `.work/tools/release-07c42cdad…/{xsh,xsht}` (needs `curl` + `sha256sum` in the
  guest, or pre-seed the binaries into the guest proof disk).

| Target | xsh | xsht |
| --- | --- | --- |
| `x86_64-unknown-linux-musl` | `f3a93bb7f20b83c7bbf1f38fee2abf1546237dfc807b329f457f4083777a7de6`, 32,182,120 B | `d022ec7b3406247d65b1c72214b8228ad1c9b2c10e11ef0e511dec2bbc59f7c0`, 48,603,752 B |
| `aarch64-unknown-linux-musl` | `79651dccb8071d203ce0aebe94ca9b76d809cd94b0dea1ede9de0dce6dcdc594`, 25,407,432 B | `4637d893a001c5506adc363c80bfa365f704226a8717cac63a44b2c038d83145`, 36,482,248 B |
| `aarch64-apple-darwin` | `4b0022dda40070cdd3f9e253a4f4b6e3fb3fc6b3fce5810c64c8ef569f09108f`, 24,577,152 B | `111bdd5de492764f985c4d0cb66faec5272cf89d89c8667cfeb96d317957f5df`, 34,753,840 B |

- **Do not use `portable-x86_64-linux-musl`** (usr `xsh-runtime-portable.lock`,
  31,054,696 B `78f09903…`): it is only a fallback for non-x86-64-v3 CPUs,
  and in it HTTP (plain included), SSH and signatures fail. Give an x86_64
  QEMU guest a v3-capable CPU model (`-cpu host` under KVM, `-cpu max` for
  TCG/installer); an aarch64 guest uses the aarch64 runtime (no portable row).

## Recommended images, hosts and stages

Two stages, each recorded honestly for what ran:

### Stage 1 — installed Laputa server/CLI disk (recommended first)

| Item | Choice |
| --- | --- |
| Image | `INSTALLER_PROFILE=qemu-maintained`, produced by `make installer-qemu-test INSTALLER_PROFILE=qemu-maintained ARCH=aarch64` on sentry (aarch64/HVF). Installed disk: `target/laputa-installer-aarch64-qemu/laputa-target.img`; kernel `target/laputa/qemu-maintained/current/vmlinuz`; serial log `target/laputa-installer-aarch64-qemu/qemu-installer.log` |
| Why | `qemu-maintained` is the aarch64 profile proof target; `installer-qemu-test ARCH=aarch64` is already qualified under HVF (`docs/QEMU.md`); the host is native aarch64 (Laputa does not cross-build; `docs/DEVELOPMENT.md`); QEMU 11.2 and ctrs `linux/arm64` are present on sentry; adapter aarch64 build is already pinned in N5 receipts (the keytool was removed in N6-B-UNIT-001) |
| Guest | installed Laputa disk, headless serial console; owned SSH server `oxish-server` on 22; root program injected by the proof disk (`LAPUTA_PROOF_DISK=/dev/vdb`, `LAPUTA_PROOF_PROGRAM=xnet-drill.xsh`); aarch64 xsh runtime `38eb927f…` and adapter `6f093ade…` (19,804,776 B) from `dev/n5/native/receipts/local-alpine-aarch64.txt` |
| Does not have | POSIX sh (stage `epsh` static binary in the proof disk), git, compiler, `ip`/`wg`/`nft`/`tcpdump`, doas binary (root program runs directly from the hook) |
| Blocked on | Laputa `CONFIG_WIREGUARD=y` + rebuilt kernel/profile/installer image (above) |

### Stage 2 — installed Laputa Desktop (`qemu-workstation`, Tinyland session)

| Item | Choice |
| --- | --- |
| Image | `INSTALLER_PROFILE=qemu-workstation`, `make installer-qemu-test INSTALLER_PROFILE=qemu-workstation` on threadripper (x86_64/KVM), with `LAPUTA_INSTALLER_GROWTH_MB=12288` (desktop state needs room; `docs/TINYLAND.md` "Keep the desktop's state across an upgrade"). Disk `target/laputa-installer-x86_64-qemu/laputa-target.img` (3.11 GB image; 65 packages) |
| Why | Workstation install/session proofs are qualified on x86_64 KVM; aarch64 Workstation is not qualified; x86_64 KVM is xnet's reference Linux dataplane; x86_64 `-cpu host` (Ryzen 9 9950X) is x86-64-v3-capable, so the standard x86_64 xsh runtime `97807843…` applies (never the portable runtime) |
| Guest | installed Workstation disk; `/usr/bin/sh` = epsh; `git`; `oxish-client` `/usr/bin/ssh`; Tinyland desktop session starts (not required for the checks until enabled); root program injected by the same proof disk; x86_64 adapter `967ed89f…` (20,398,240 B) from `dev/n5/native/receipts/threadripper-alpine-x86_64.txt`; xsh x86_64 runtime `97807843…` |
| Guest SSH server | Workstation has no SSH server: `setup.xsh` starts `oxish-server --mode login` from the pinned ssh-build release binaries staged on the proof disk (same pattern as `tests/integration/developer_ssh.xsh`), with a lab-only accounts file under `/tmp/xnet-lab` (no installed-system config rewrite) |
| Desktop GUI | Not exercised by the N6 checks unless a separate Tinyland proof run is added; booting the installed Workstation disk and running the CLI/SSH/Git/DNS/roaming/suspend/reconnect checks does not prove the desktop session. Headless boot needs the profile's GPU devices (`virtio-gpu-pci` + `virtio-gpu-gl-pci` and `-display egl-headless` on a virgl-capable Linux host) for the desktop itself; the checks wait on the root drill, not on the desktop's ready marker. Record `desktop_session=not-run` if the GUI is not driven |
| Outstanding | LAP-164 (`installer-qemu-test` with `qemu-workstation`), the kernel change, and the image build cost; laputa slot needed |

### Fallback — boxes aarch64 image

Use `~/alpine/images/20261226T092037Z` (unpack `disk.raw`) when no Laputa
slot/window is available: aarch64 HVF, Alpine edge, OpenSSH sshd, user
`josh`. This image has no Laputa CI proof hook and no `LAPUTA_PROOF_DISK`
injection, so it needs its own injection path (serial console expect and/or
the root-channel workaround above); `run.sh` refuses `XNET_VM_PROFILE=boxes`
with exit 3 until that path is implemented (`TODO(fallback)`). Boot is UEFI
(`edk2-aarch64-code.fd`/`edk2-aarch64-vars.fd`); verify the image's boot
loader (extlinux/grub from `usr/host/alpine/vm/disk.xsh`) at first probe.
Checks run against the Alpine guest are labelled `fallback=boxes` and are
never Laputa qualification.

### Why not x86_64 on sentry or aarch64 on threadripper

Laputa builds and boots natively for the host architecture only
(`docs/DEVELOPMENT.md`: no cross-architecture build; `vm.host_target`).
x86_64 TCG on an arm64 Mac (Penryn) is slow and non-v3, which forces the
broken `portable-x86_64-linux-musl` runtime or fails; aarch64 on threadripper
is not a laputa host target.

## Build cost and window

| Piece | Estimate / measured | Notes |
| --- | --- | --- |
| Laputa stage 1 (`qemu-maintained`, aarch64, sentry) | Cold: network `make fetch` + `make seed` (builds XSH seed in Docker from the XSH checkout pinned in `infra/asterinas/inputs.lock`) + `make mirror` (Rust) + kernel build (~9 min) + ~20 profile roots' package builds + profile compose + installer ISO compose; then `installer-qemu-test` itself ≈ 97 s warm. Warm rerun: minutes (`installer-profile` no-op, image build ≈ 25 s, install ≈ 14 s, installed boot ≈ 30 s) | Does not need `make publish` for profile roots (profile build needs no mirror); the CI installer root imports installer roots from the local mirror (`baselayout xsh xinit laputa-fs laputa-net e2fsprogs xfsprogs`, `docs/INSTALLER.md`) |
| Laputa stage 2 (`qemu-workstation`, x86_64, threadripper) | Heavier: 65 packages (LLVM toolchain, rust-nightly, chromium, mesa, ghostty, kernel 7.2.15, kernel build ~554 s alone) + 3.11 GB image + installer; cold build is hours on the loaded shared host; install warm ≈ 97 s + desktop-state growth | Needs a laputa slot and a quiet-ish window; LAP-164 outstanding; `target/` on threadripper is another lane's tree |
| boxes fallback image | No build; unpack 8 GiB (minutes) + boot | Root-channel caveat |

**Recommendation:** do not start any build now. The `CONFIG_WIREGUARD=y`
change is prepared as laputa#282 for the owner to merge; then ask the CoS for
(1) which laputa commit xnet pins (sentry checkout `64cb803d`, origin/master
`0ea4ceef` plus the merge of #282 — pin the merge commit; threadripper tree
`3fcf902e` belongs to another lane), and (2) an agreed window for the stage-1
`qemu-maintained` aarch64/HVF build on sentry. Stage 2 `qemu-workstation` waits for the
laputa-side LAP-164/Workstation build window on threadripper. The harness
fails closed (`exit 3`) until the installed disk exists, so no VM work can
bite before the window.

## How the VM is driven headlessly

`dev/n6/vm/run.sh` implements this parameterized driver; the interface
values depend on the image and are marked `TODO(image)` where the final
image contract must be confirmed.

1. **Inputs (fail closed, exit 3):** `XNET_VM_DISK` (installed raw/qcow2
   disk), `XNET_VM_PROOF_DISK` (ext4/qcow2 proof disk with `setup.xsh` and
   payloads; for the fallback a kernel/rootfs pair). Missing files, unknown
   arch/accel, or a tap mode without an isolated netns exit 3 with a message
   naming the Laputa target and profile that produce the disk.
2. **Disks:** boot a fresh `qemu-img create -f qcow2 -b <disk> -F raw
   <work>/root-overlay.qcow2` so the installed disk is never written; x86_64
   firmware boot copies `edk2-i386-vars.fd` per run. Root disk id `root`,
   device `virtio-blk-pci` (x86_64) or `virtio-blk-device` (aarch64);
   proof disk id `proof`, `readonly=on`, device `virtio-blk-pci`/`-device`,
   which is `/dev/vdb`.
3. **Machine:** x86_64: `-M q35,accel=kvm -vga none -cpu host -smp 2 -m
   1536M` (+ `-device virtio-gpu-pci,xres=1280,yres=800` for the 2D profile;
   Workstation: `-device virtio-gpu-pci,… -device virtio-gpu-gl-pci,…` and
   `-display egl-headless` when the desktop is exercised); OVMF pflash pair
   with `unit=1` `snapshot=on`; `-smbios
   type=11,value=laputa.cmdline-extra=<words>`. aarch64: `-M
   virt,accel=hvf,highmem=on -cpu host -smp 2 -m 1536M -kernel <vmlinuz>
   -append "<console words> ignore_loglevel devtmpfs.mount=1
   root=PARTLABEL=LAPUTA_ROOT rootfstype=ext4 rootwait rootdelay=2 rw
   init=/init loglevel=8 XSH_LINUX_REAL=1 XSH_UNIX_REAL=1 <words>"`.
   Words: `LAPUTA_PROOF_DISK=/dev/vdb LAPUTA_PROOF_PROGRAM=xnet-drill.xsh
   LAPUTA_GENERATION_ID=current LAPUTA_BOOT_SERIAL=1`; do **not** include
   the profile proof flag (`LAPUTA_WORKSTATION_PROOF`, etc.) — that would run
   laputa's own desktop proof. TODO(image): confirm whether the installed
   image's default `LAPUTA_*` inittab entries are inert without the flag.
4. **Serial console + expect:** `-serial file:<console.log>` (or `stdio` only
   in an interactive debug mode); `serial_wait MARKER TIMEOUT` polls the log
   for markers and aborts on failure markers (`Kernel panic`, `not syncing`,
   `LAPUTA_STATE_RESCUE`, `LAPUTA_WORKSTATION_FAILED`,
   `XNET_GUEST_CHECKS_FAILED`). Markers used: boot/install evidence
   `LAPUTA_STATE_PROOF_*` / `LAPUTA_GENERATION_*` / `LAPUTA_WORKSTATION_READY`
   (only if the desktop is exercised), and our `XNET_EVENT` /
   `XNET_CHECK` / `XNET_GUEST_CHECKS_DONE` lines printed to `/dev/console`
   by the root drill.
5. **Monitor socket (suspend/resume, link flap, quit):**
   `-monitor unix:<work>/monitor.sock,server=on,wait=off`; `monitor_cmd
   stop|cont|set_link net0 off|on|quit` connects with `socat` (or `nc -U` or
   `python3`), sends the HMP line, and records wall-clock milliseconds.
   QMP is the alternative (laputa uses QMP `system_reset`/`screendump`/
   `query-blockstats` via `vmlib`); HMP suffices for `stop`/`cont`/`set_link`
   in a POSIX shell driver. TODO: switch to QMP over the pinned XSH unix
   stream module if a QMP-only operation (screendump, blockstats) is needed.
6. **Copy-in:** the proof disk is a read-only ext4 image built on the host
   from a staging directory: `mkfs.ext4 -q -F -d <staging> <raw> 512M` on
   Linux (threadripper), or inside the pinned Alpine container
   (`docker run --rm --network none -v <dir>:/w alpine mkfs.ext4 ...`) on
   macOS where no host `mkfs.ext4` exists; attach raw or `qemu-img convert
   -O qcow2`. Staging contents: `setup.xsh` (copies `xnet-drill.xsh` to
   `/usr/lib/laputa/`, keeps the disk mounted read-only), `xnet-drill.xsh`
   (runs `guest-checks.sh` with the guest's shell or the staged static
   `epsh`), `guest-checks.sh`, the pinned xnet `xsh` runtime, `xnet-src.tar`
   (the `src/` closure), the `adapter` binary for the guest arch,
   certs/CA, `agent.json` template (guest path layout), lab zone/split DNS
   files, `tests/netns/dns_client` + `dns_stub`, and optional `epsh`.
   Digests are verified in the guest against a manifest the host writes into
   staging (`payload.sha256`). TODO(image): confirm the proof hook runs our
   `setup.xsh` verbatim and `/usr/lib/laputa` is writable on the overlay;
   if the image's own `workstation-proof-hook.xsh` changes, adapt `setup`.
   Secondary copy-in path (once a guest SSH server is up): the host's own
   `openssh`/`oxish` client over `hostfwd` 127.0.0.1:2222 → guest:22, used
   for out-of-band control only, never for the xnet checks.
7. **Network topology (no host routes/DNS touched):**
   - **Primary (QEMU user-mode networking):** `-netdev
     user,id=net0,hostfwd=tcp:127.0.0.1:<ssh_port>-:22` +
     `-device virtio-net-pci,netdev=net0`. Guest `eth0` gets 10.0.2.15 with
     slirp DHCP and DNS 10.0.2.3. Guest reaches host-side lab services bound
     on host loopback at `10.0.2.2:<port>` (slirp's host alias); host reaches
     the guest only through `hostfwd` on 127.0.0.1 (equivalent to a UTM/
     libvirt user net; no bridge, no host route, no resolv.conf edit).
   - **Lab controller/relay/peer placement.** Everything xnet-lab runs in
     scratch directories on the host and must not use the host netns:
     - **Linux KVM host (stage 2, and stage 1 if run on threadripper):**
       the laputa `tests/integration/guest_drill.xsh` pattern — one
       unprivileged user+netns (or the pinned `xnet-netns:alpine3.25-n3`
       Alpine container with `--network none --privileged`) owns the guest
       QEMU and the lab. Inside it, `ip netns` `svc` runs controller (TLS),
       relay (TLS), and the xnet DNS/STUN services bound to loopback; a
       sibling netns `peer` runs the second xnet node (agent + adapter,
       kernel WireGuard) joined to `svc` by veth (to the `services`
       namespace via veth, because shipping the `svc`/`peer` namespaces
       inside one `unshare -Urn` netns gives root in the namespace without
       the host). QEMU's slirp runs in the same namespace as `svc` so
       10.0.2.2 reaches controller/relay; guest→peer direct UDP goes through
       slirp to the `peer` veth address, peer→guest direct UDP arrives via
       `hostfwd=udp:127.0.0.1:<p2g_udp>-:<wg_listen_udp>` (slirp forwards to
       the guest's underlay port). No host interface, route, nft or resolver
       is touched; all state under the scratch/work dir; tear down netns,
       containers, and scratch on exit.
     - **macOS HVF (stage 1 on sentry):** no user/netns or tap (laputa
       notes the macOS drivers give the guest a socket link with no peer);
       use the two-guest slirp lab: the peer is a second QEMU guest (a copy
       of the same installed disk with its own overlay/vars, or the fallback
       Alpine image) on its own `-netdev user,hostfwd=udp:127.0.0.1:<p2g_udp>-…`
       so guest 1 reaches peer 2 by `10.0.2.2:<p2g_udp>`; the lab
       controller/relay run as plain host processes bound to 127.0.0.1
       (reachable at 10.0.2.2, no host routes/DNS); peer-to-guest 1 uses
       guest 1's own `hostfwd udp`. Still no host network changes. Cost:
       two guests (~1.5 GB each) on an 18-CPU/48 GB host.
   - **Fallback tap mode (only inside an isolated netns):** `-netdev
     tap,id=net0,ifname=<tap>,script=no,downscript=no` is refused unless
     `XNET_VM_NETNS_ISOLATED=1` and `XNET_VM_NETNS=<name>` are set by the
     lab driver (the netns is created unprivileged inside a container, as
     the netns harness does). Never a host bridge/tap.
8. **Underlay capture (zero-plaintext):** `-object
   filter-dump,id=cap,netdev=net0,file=<capture.pcap>` records every frame
   on the guest NIC (direct WireGuard UDP, relay TLS, DHCP, DNS) with no
   privileges or host tap; the host greps it (byte scan with `grep -a -F`
   and packet decode if `tcpdump` exists) for the unique application marker.
   Positive control: the same marker arrives at the peer through the mesh
   (`ssh` output, a copied file, a git object, the DNS answer). The in-guest
   wireguard interface (`wg0`) is not in this capture; the marker is not
   expected to be plaintext there either for SSH/Git (SSH/TLS are encrypted
   above the tunnel); for a raw mesh TCP/UDP marker test it would appear.

## xnet client installation in the guest

- **Runtime:** pinned XSH `release-07c42cdad…` musl binary for the guest
  arch copied onto the proof disk to `/tmp/xnet-lab/bin/xsh` (0700, root);
  never the portable x86_64 runtime (x86_64 guest CPU is v3-capable: `-cpu
  host` under KVM, `-cpu max` in TCG). `XSH_MODULE_PATH=/tmp/xnet-lab/src`.
  `dev/acquire` is not used in the guest (`curl`/`sha256sum` absent on
  Laputa; the proof disk is the transport).
- **Source closure:** `tar` of xnet `src/` only, extracted to
  `/tmp/xnet-lab/src`; `dev/` and `tests/` go only where needed
  (`tests/netns/dns_client`, `dns_stub` are XSH scripts copied as helpers).
  `dev/check-runtime.xsh` is not needed in the guest; the host verifies the
  xsh digest from the proof manifest and the guest re-checks `xsh --version`
  and byte hashes.
- **adapter:** pre-built for the guest arch, copied from pinned N5
  builds (aarch64 adapter `6f093ade…` 19,804,776 B; x86_64 adapter
  `967ed89f…` 20,398,240 B; from `dev/n5/native/receipts/`), installed to
  `/tmp/xnet-lab/bin/xnet-adapter`, mode 0755, root-owned, digest verified.
  The transitional keytool was removed in N6-B-UNIT-001 (keys and signing run
  in-process in the pinned XSH runtime), so no keytool binary is staged.
  Laputa images carry no compiler or `openssl-dev`; do not build in the
  guest. (If a future laputa image adds them, building in the guest is
  optional; the pinned binaries keep the receipt reproducible.)
- **Config (lab-only, scratch, no production defaults):** all under
  `/tmp/xnet-lab/` (0700 root) or `/home/<user>/xnet-lab` for user-level
  probes; never `/etc/laputa`, never a package or generation change:
  - `agent.json` (mode 0600): `contracts.node.AgentConfig` — device `guest`
    (or `laputa-vm`), interface `wg0`, listen_port 51820, `control_seed`/
    `wg_private_key` empty until enroll, `controller: {address: 10.0.2.2,
    port: <ctrl>, server_name: ctrl, ca_file: /tmp/xnet-lab/certs/ca.pem,
    ca_sha256: <pinned>}`, `adapter_binary` under
    `/tmp/xnet-lab/bin`, `state_dir: /tmp/xnet-lab/state/guest` (0700),
    port bases 51830/52840, `lease_ms`, `underlay_peers` (the peer's underlay
    endpoint; for direct mode `10.0.2.2:<peer_udp>` via slirp or the peer
    netns address in the Linux topology), optional `relay_ca_file`.
  - CA/cert material generated in the host lab scratch (dev-only `openssl`,
    as in `tests/netns/n2.sh`/`n3.sh`), copied to `/tmp/xnet-lab/certs`,
    never into the installed system.
  - `controller.xsh` lab config / relay config / policy / zone+split files
    live on the host lab scratch; the invitation file is copied to
    `/tmp/xnet-lab/invite.json` (0600, one use, TTL minutes) and consumed by
    `agent.xsh enroll`; after enrollment it is removed and the receipt notes
    `re_enrollment=none`.
- **Node/CLI invocation in the guest:** there is no supervised node daemon in
  xnet yet (`docs/n3-relay-review.md`: node agent does not launch path
  agents outside harnesses). The guest drill runs:
  - `xsh src/node/agent.xsh enroll --agent … --invitation …`
  - `xsh src/node/agent.xsh sync --agent … [--mode relay]` (one-shot
    reconciliation; the drill loops it on a bounded timer during reconnect
    checks and records that the loop is harness-driven, not a daemon)
  - `xsh src/node/agent.xsh status --agent …` (must exit 0 to prove
    convergence)
  - `xsh src/policy/apply_firewall.xsh --interface wg0 --self guest --policy
    … --devices …` when a policy is set (or via the sync path, which applies
    the map's firewall); `src/dns/server.xsh` on 127.0.0.1:53 for private DNS;
    `src/path/agent.xsh` (harness config) for direct-path migration/roaming
    checks, or `--mode relay` for the relay-only baseline.
- **Adapters/keys:** the agent starts one adapter per peer from
  `adapter_binary`; the adapter reads the relay grant/path file on every
  connect attempt, so a relay restart or endpoint change is recovered with a
  fresh grant from the next sync (bounded backoff; `docs/reviews/n3-relay-review.md`
  finding 4).

## Check list with PASS criteria and expected receipt lines

Receipt: `dev/n6/vm/receipts/laputa-desktop-vm.txt`. Each console line is
`XNET_CHECK <check> PASS <fields>`, `XNET_CHECK <check> FAIL <reason>` or
`XNET_CHECK <check> UNSUPPORTED <reason>`, and `run.sh` copies it verbatim;
the host adds its own `XNET_CHECK zero-plaintext-host …` and `summary` lines
and raw excerpts. In the table below `PASS <check> <fields>` abbreviates the
console line `XNET_CHECK <check> PASS <fields>`. A skipped/unsupported check
is never counted as PASS.

`docs/acceptance.md` report classes: boot/install evidence is Tested only
with the exact image digest and liputa commit; checks that did not run are
Unverified with the blocker.

| # | Check | PASS criteria | Expected receipt lines |
| --- | --- | --- | --- |
| 0 | **boot + install evidence** | Installed disk boots on the declared arch/accel to the CI boot hook; install evidence present: `LAPUTA_BOOT_MARKER`, `LAPUTA_STATE_*`/generation receipt `/var/lib/laputa/generation.json` SHA-256 equals the profile receipt (`installer-qemu-test` timing line), no `Kernel panic`/`LAPUTA_STATE_RESCUE`/`LAPUTA_WORKSTATION_FAILED`; proof hook ran (`XNET_GUEST_CHECKS_STARTED`). Host records image/disk SHA-256, laputa commit, qemu version, kernel `uname -r`, arch, accel | `PASS boot-installed arch=… kernel=… generation_sha256=… image_sha256=…`; `PASS boot-install-proof phases=8 clean_shutdown=yes`; `PASS boot-wireguard module=present version=…` (fails on stock Laputa: `# CONFIG_WIREGUARD is not set` — blocker witness) |
| 1 | **node/agent join to scratch lab controller** | `agent.xsh enroll` returns `enrolled device=<dev> v4=<100.64.x.y> v6=<fd00::…>`; `agent.xsh sync` returns `sync device=<dev> generation=<n> peers=<p> active=<a>`; `agent.xsh status` exits 0; no production controller/relay hostnames in config; invitation consumed | `PASS node-join device=… v4=… v6=… generation=… controller=10.0.2.2:<port> ca_sha256=…`; `PASS node-status converged=yes` |
| 2 | **SSH from guest to peer over xnet** | `ssh` from the guest to the peer's mesh address runs an interactive command and returns the unique marker; file copy (`oxish-scp` or `ssh 'cat > file'`) lands with matching SHA-256; latency recorded | `PASS ssh-guest-peer command_exit=0 marker=… elapsed_ms=…`; `PASS ssh-guest-peer copy bytes=… sha256=… elapsed_ms=…` |
| 3 | **SSH from peer into the guest over xnet** | Peer connects to the guest's mesh address (`<guest mesh v4>`:22, `oxish-server --mode login`), runs a command and writes/reads a marker file in the guest scratch; guest checks the marker file content. Requires the guest SSH server (installed on `qemu-maintained`; brought from the ssh-build release on `qemu-workstation`); if absent, `UNSUPPORTED ssh-peer-guest reason=no-ssh-server-in-image` | `PASS ssh-peer-guest marker=… elapsed_ms=…`; `PASS ssh-peer-guest guest-file-sha256=…` |
| 4 | **Git over xnet SSH transport** | On the peer (lab netns or second guest) a scratch bare repo is served over SSH (oxish git mode, as `tests/integration/developer_ssh.xsh`); from the guest: clone over `ssh://git@<peer-mesh-ip>:<port>/app.git` (git uses the installed/`/usr/bin/ssh` client and `~/.ssh` known_hosts with the peer host key), commit a marker file, push, clone again into another dir and verify the file bytes. Requires `git` in the guest (present on `qemu-workstation`; absent on `qemu-maintained` → `UNSUPPORTED git-over-xnet reason=no-git-in-image` or stage only on stage 2) | `PASS git-clone-over-xnet rev=… elapsed_ms=…`; `PASS git-push-over-xnet commit=… file_sha256=…`; `PASS git-clone-roundtrip sha256=…` |
| 5 | **private DNS via xnet resolver, no leak** | `src/dns/server.xsh` runs in the guest on `127.0.0.1:53` as root with the lab zone/split files and `--upstream 127.0.0.1:5300` where the scripted DNS stub logs every forwarded query; `/etc/resolv.conf` (backed up first, restored after) names `127.0.0.1`; `dns_client` query for the mesh name `<name>.<zone>` gets the zone answer (A/AAAA from the peer map); a non-mesh name is forwarded and answered by the stub; stub log contains the non-mesh query and **no** xnet/mesh name; the guest's upstream DHCP resolver `10.0.2.3` is never queried for mesh names (slirp DNS query capture or `filter-dump` shows no mesh name plaintext to the upstream port); additionally the guest's non-xnet query capture (the stub log + the captured DNS packets to 10.0.2.2:5300) shows no xnet name | `PASS dns-mesh-lookup name=… answer=… elapsed_ms=…`; `PASS dns-split-forward name=… upstream=127.0.0.1:5300`; `PASS dns-no-leak upstream_mesh_hits=0 upstream_nonmesh_hits=1`; `PASS dns-resolv-conf nameserver=127.0.0.1 restored=yes` |
| 6 | **roaming** | While an SSH session is open (long-running guest command or repeated `ssh peer` probes), the host changes the underlay: (a) `monitor_cmd set_link net0 off` 2 s then `on` (slirp NAT remap), or (b) relay restart with a new grant/relay endpoint, or (c) peer underlay endpoint moved (peer adapter restarted on a new port and controller map updated); the guest's probe loop records the last success before the event and the first success after; PASS when SSH and DNS work again and the xnet path file/adapter reports the new peer endpoint (`mode=direct` or `mode=relay`), and the existing WireGuard handshake resets (new handshake ts) without re-enrolling; record `reconnect_ms` | `PASS roaming-resilience event=link-flap failure_observed=yes reconnect_ms=…`; `PASS roaming-resilience ssh_ok=yes dns_ok=yes path_mode=… endpoint=…`; `PASS roaming-no-reenroll invitation_used=no generation_unchanged=yes` |
| 7 | **suspend/resume** | QEMU `stop` then `cont` (monitor) for ~5 s while idle and again with an open SSH session: guest prints `XNET_EVENT suspend-ready`; host sends `stop`, waits, `cont`; guest sees the wall/monotonic jump, then a new SSH connection and DNS lookup succeed within the bound (e.g. ≤30 s), adapter/node still converged (`status` exit 0); record `resume_ms` (stop→cont) and `reconnect_ms` (cont→first success). If a stale session stays open it may need TCP retransmit/timeout; the check requires a fresh session (and reports whether the old one resumed or failed) | `PASS suspend-idle stop_ms=… resume_ms=… ssh_ok=yes dns_ok=yes reopened_ms=…`; `PASS suspend-session old_session=… new_session_ok=yes reopened_ms=…`; `PASS suspend-status converged=yes` |
| 8 | **reconnect after relay/controller restart** | Host restarts the lab relay (stop file, then start) and separately the controller; guest sync loop runs (bounded interval, recorded as harness-driven) without any new invitation; `agent.xsh sync` succeeds, `status` exits 0, adapter gets a fresh relay grant and reconnects, SSH/Git/DNS work again; record `reconnect_ms`; PASS requires `re_enrollment=none` (same device identity/public key, same generation or a higher map generation, no invite file) | `PASS reconnect-relay-restart restart_ms=… sync_ok=yes reconnect_ms=…`; `PASS reconnect-controller-restart restart_ms=… sync_ok=yes reconnect_ms=…`; `PASS reconnect-no-reenroll invite_absent=yes device_key_unchanged=yes` |
| 9 | **zero plaintext on the underlay** | Host capture `-object filter-dump` on the guest NIC covers the whole check window; unique marker generated in the guest (`XNET-VM-MARKER-<hex>`) is sent through SSH stdout, the copied file, the Git commit/file, and (optionally) a DNS TXT/mesh query; positive control: peer observed the marker end-to-end; negative: `grep -a -c` of the pcap for the marker is 0 (and tcpdump decode if available); capture packet/byte counts recorded; TLS relay records seen if relay mode, WireGuard UDP (UDP 51820/52840 or relay 18443) seen as expected | `PASS zero-plaintext marker=… peer_observed=yes`; `PASS zero-plaintext pcap_marker_hits=0 pcap_bytes=… pcap_packets=…`; `PASS zero-plaintext relay_marker_hits=0` (when relay logs exist) |
| 10 | **route/DNS evidence** | In the guest: `/proc/net/route` (or `ip route` if present) shows mesh routes via `wg0` and **no default route via `wg0`** (default stays on `eth0`); `/etc/resolv.conf` names the xnet resolver (`127.0.0.1`); `agent.xsh status` exit 0; firewall: `apply_firewall` applied with the lab policy and the `xnet` table present (if `nft` readback unavailable in the image, record `UNSUPPORTED firewall-nft-readback reason=no-nft-tool-in-image`; status + traffic denial checks stand in); `/proc/sys/net/ipv4/ip_forward` unchanged/0 unless the lab scenario requires it | `PASS route-evidence mesh_via_wg0=yes default_via_eth0=yes default_via_wg0=no`; `PASS dns-evidence resolv_conf=127.0.0.1`; `PASS firewall-evidence table=xnet applied=yes readback=…` |

### Receipt format (`dev/n6/vm/receipts/laputa-desktop-vm.txt`)

```text
case=N6-F-UNIT-003
title=installed Laputa Desktop VM integration through xnet
date=<UTC RFC3339>
xnet_commit=<git sha of the xnet tree>
laputa_commit=<git sha of the laputa tree>
laputa_profile=qemu-maintained|qemu-workstation|boxes
stage=1|2
image=<path> disk_sha256=<sha256> image_bytes=<n>
laputa_installer_iso_sha256=<sha256 or n/a>
xnet_image_sha256=<sha256 of the installed disk overlay backing? record disk_sha256>
xsh_sha256=<xsh binary digest for guest arch> xsh_release=release-07c42cdad…
xsht_sha256=<xsht digest or n/a in guest>
adapter_sha256=<digest>
qemu_version=<qemu-system-<arch> --version first line>
host=<hostname> host_uname=<uname -a> accel=kvm|hvf
guest_kernel=<uname -r from guest> guest_arch=<arch>
guest_user=<user running the drill> guest_posix_sh=<path or n/a>
boot_words=<LAPUTA_PROOF_DISK=… LAPUTA_PROOF_PROGRAM=…>
net_mode=user hostfwd=tcp:127.0.0.1:<port>-:22
--- boot/install ---
XNET_CHECK boot-installed PASS ...
...
--- checks ---
XNET_CHECK node-join PASS sync='sync device=... generation=...'
...
XNET_CHECK zero-plaintext-host PASS pcap_marker=... pcap_marker_hits=0
XNET_CHECK summary pass=<n> fail=0 unsupported=<n>
--- unsupported / not run ---
XNET_CHECK <check> UNSUPPORTED reason=...
--- raw excerpts ---
| <serial console excerpt lines prefixed with '| '>
| qemu: <qemu log excerpt>
pcap_bytes=<n>
```

The receipt is written only by a real run of `run.sh` on an actual image; a
dry-run plan is not written there (`plan` prints to stdout or a
`probe-*.txt` file). Never copy a probe receipt over the qualification path.

## Stage-1 lab run record

Run with `sh dev/n6/vm/run.sh lab-stage` then `lab-run` (macOS: put
`/opt/homebrew/bin` on `PATH` for the aarch64 qemu). Inputs: the installed disk
at `../laputa/target/laputa-installer-aarch64-qemu/laputa-target.img` and its
kernel `target/laputa/qemu-maintained/current/vmlinuz`, the pinned aarch64
`xsh` and `xnet-adapter` (built in the arm64 `xnet-netns:alpine3.25-n3-arm64`
container), and the host tools (`mke2fs` from e2fsprogs, `openssl`,
`ssh-keygen`).

Topology: alpha = installed Laputa aarch64 VM (the node under test), beta = a
lab peer from the same disk. Both boot the installed disk with `snapshot=on`;
adjacent NICs are QEMU user-mode networking (slirp, 10.0.2.15, host at
10.0.2.2) for the controller (10.0.2.2:8443) and relay (10.0.2.2:1443), plus a
QEMU socket netdev point-to-point LAN (eth1, 10.99.1.11/10.99.1.12) for the
direct path and credential-free markers. The host captures alpha's LAN NIC
(`filter-dump`) for the zero-plaintext check.

Lab-only steps inside the disposable VM copies (the installed disk image is
never changed; each is recorded in the receipt header):

- the drill replaces `/etc/nftables.conf` with an accept-all-input ruleset
  (original saved in `/tmp/xnet-lab/nftables.conf.orig`) and applies it with
  `nfcrt`: the maintained image's default input policy drops inbound underlay
  UDP and the mesh interface, and the firewall oneshot reloads the file during
  boot;
- alpha appends the lab SSH key to `/etc/oxish/accounts` (backup and restore
  at the end) and restarts `oxish` through `xinit`;
- alpha serves LAN markers for "enrolled" (beta enrolls after it, so addresses
  are deterministic: alpha 100.64.0.1), "stable" (beta's SSH check runs after
  the disturbance checks) and "done"; beta serves "ssh-done".

The drill's submit order on alpha: boot → lab firewall → net → fingerprint
serve → enroll → daemon sync → direct path → dataplane UDP/TCP echo → flap
(host `set_link nic1 off`) → relay fallback → relay restart (host stops and
starts the relay) → link restore → direct recovery → host `stop`/`cont` 6 s
suspend/resume → beta SSH gate → DNS (mesh name, split name, upstream stub) →
idle memory (`smaps_rollup` PSS/RSS of the daemon) → restore. Beta: boot → lab
firewall → net → wait "enrolled" → enroll → daemon sync → echo servers →
direct path → wait "stable" → SSH into alpha's mesh address 100.64.0.1:22
with the pinned host-key fingerprint → signal "ssh-done" → git
`UNSUPPORTED` (the qemu-maintained image has no git) → wait "done".

`docs/acceptance.md` records the receipt's results and residuals.

## Risks and blockers

1. **Laputa kernel has no WireGuard** (`# CONFIG_WIREGUARD is not set`,
   `# CONFIG_MODULES is not set` on both arch at laputa `64cb803d`): the
   hard blocker for any stock Laputa image. Needs a laputa kernel config
   change, rebuilt `linux` package, profile and installer image.
2. **Image build cost and laputa slot**: no Laputa image is built on either
   host; the sentry checkout is at `64cb803d` (origin 2 ahead), the
   threadripper tree belongs to another lane (`3fcf902e`). Need a laputa
   worktree/slot from the CoS; stage 2 (Workstation, 65 packages, 3.11 GB)
   is a multi-hour cold build on a loaded shared host. No build attempted
   now.
3. **LAP-164** (`installer-qemu-test` with `qemu-workstation`) is still
   outstanding on the laputa side; the x86_64 desktop installer proof is not
   known to pass yet. Stage 1 (`qemu-maintained`, aarch64, HVF) is the
   qualified profile and needs no desktop.
4. **No POSIX shell on `qemu-maintained`**, no SSH server on
   `qemu-workstation`, no `git` on `qemu-maintained`, no `ip`/`wg`/`nft`/
   `tcpdump` on either: the proof disk carries a static `epsh` (digest not
   pinned yet), the guest drill uses `/proc` + xnet's own modules for route
   evidence, and the SSH/Git/DNS checks are assigned per stage (stage 1 can
   run SSH both ways via `oxish`; Git and the desktop are stage 2).
5. **Guest xsh runtime vs Laputa's xsh**: the guest has Laputa's installed
   `/usr/bin/xsh` (different commit, e.g. `93f6b993` on the host build) and
   the xnet client must run under the pinned xnet runtime (`07c42cdad`),
   copied to `/tmp/xnet-lab/bin/xsh`. Two XSH runtimes coexist; receipts
   name both. The pinned `xsh` has the standard modules xnet's `src/` imports; it
   must be verified in the guest on first run (the N5 native receipts cover
   it in Alpine containers, not on Laputa's kernel/userland yet).
6. **Guest arch / CPU model**: x86_64 guest must present x86-64-v3 (`-cpu
   host` under KVM) or HTTP/SSH/signatures fail with
   `portable-x86_64-linux-musl`; never select the portable runtime. aarch64
   uses the aarch64 runtime.
7. **macOS HVF has no tap**, so stage-1-on-sentry needs the two-guest slirp
   lab (or run stage 1 on threadripper x86_64 KVM with the pinned
   `xnet-netns:alpine3.25-n3` image, present per the N5 receipt) to get a
       peer and a direct-path
   capture. The Linux container pattern is the better-evidenced path for
   zero-plaintext/direct checks; record which topology ran.
8. **No node daemon**: sync/reconnect is harness-driven; "automatic
   reconnect" is the adapter's own retry plus the harness sync loop. The
   receipt must say so and not claim a supervised daemon.
9. **Time bounds**: reconnect/suspend/resume bounds are recorded from wall
   clock on a loaded shared host; run in an agreed window and record host
   load, and treat bounds as measured values, not SLOs.
10. **Fallback boxes image** is Alpine edge, not Laputa, has no root channel
    by default (needs offline root-key/boot-hook injection into a copy of
    `disk.raw` or a boxes/usr change), and its kernel WireGuard module is
    unverified until first boot. Supporting evidence only.

## Coordination questions for laputa + usr (via the CoS)

Laputa (patch ready as laputa-systems/laputa#282, branch `feat/kernel-wireguard` `cbc019de` on `0ea4ceef`; owner-merged):

1. Enable `CONFIG_WIREGUARD=y` in
   `packages/linux/files/config/x86_64/base-x86_64.fragment` and
   `packages/linux/files/config/aarch64/base-aarch64.fragment`
   (`CONFIG_MODULES` is off, so it must be built in), rebuild the `linux`
   package and the `qemu-maintained` and `qemu-workstation` profiles and
   installer image, and record the commit + kernel digest. Is a laputa slot
   available for this, and which commit should xnet pin?
2. Confirm the installed-disk injection contract used by this design: an
   `installer-qemu-test` disk is CI-installed (proof hooks in `/etc/rc.d`),
   `LAPUTA_PROOF_DISK=/dev/vdb` + `LAPUTA_PROOF_PROGRAM=xnet-drill.xsh`
   runs our `setup.xsh` as root and then `/usr/lib/laputa/xnet-drill.xsh` as
   root with the proof disk mounted read-only at `/run/laputa-proof`; boot
   through a qcow2 overlay and copied OVMF vars leaves the disk unchanged.
   Does the hook stay stable, and is `/usr/lib/laputa` writable on the
   overlay (we assume yes, as laputa's own `workstation-proof-setup.xsh`
   copies there)?
3. Stage 1 image: is `qemu-maintained` the intended server/CLI installed
   disk for xnet (oxish-server on 22, no POSIX sh/git), or should stage 1
   instead use `qemu-developer` (Posix shell + git + ssh client, no SSH
   server) or `qemu-workstation` for both stages? For `qemu-maintained`, can
   laputa provide a built static `epsh` binary for aarch64 and x86_64 (digest
   pinned) so `guest-checks.sh` runs in the guest, or should we run the
   checks via an XSH drill only?
4. Stage 2 image: is the `qemu-workstation` installer proof (LAP-164) going
   to land, on threadripper x86_64 KVM with `LAPUTA_INSTALLER_GROWTH_MB=12288`,
   and can xnet use the resulting `laputa-target.img`? Should the stage 2
   checks wait for the Tinyland desktop (virgl host GPU, `-display
   egl-headless`) or run headless on the installed Workstation disk with the
   desktop recorded as not exercised?
5. Should the VM be built on sentry (`aarch64` HVF, `qemu-maintained`
   installer proof qualified) or on threadripper (`x86_64` KVM, where the
   xnet netns container and the `qemu-workstation` proof live)? The
   recommendation is stage 1 on sentry, stage 2 on threadripper; confirm the
   window and that the build does not run in another lane's checkout.
6. Which laputa commit should xnet's receipt pin (sentry is at
   `64cb803d`, `origin/master` `0ea4ceef`; threadripper at `3fcf902e`)?

usr / boxes:

7. usr has answered: no usr change is needed for the guest xnet client and no
   usr integration; usr admission does not apply in the VM. Only if the
   fallback boxes image is used: what is the intended root channel on a
   boxes image (the image authorizes only user `josh` and has no
   doas/sudo; passwords are sealed), and is offline injection of a root
   authorized key/boot hook into a copy of `disk.raw` acceptable, or is
   there a supported field? (The boxes image is Alpine, not Laputa, so it is
   supporting evidence only.)

## Next steps

1. Send the coordination questions via the CoS; wait for the laputa slot and
   the `CONFIG_WIREGUARD=y` change.
2. When the stage-1 installed image exists: build the proof disk staging
   (xsh 07c42cdad aarch64, xnet `src/`, adapter aarch64, certs, zone/split,
   `epsh`, `guest-checks.sh`, `setup.xsh`, `xnet-drill.xsh`), run
   `sh dev/n6/vm/run.sh` with `XNET_VM_DISK=... XNET_VM_KERNEL=...
   XNET_VM_PROOF_DISK=...`, and capture the receipt under
   `dev/n6/vm/receipts/laputa-desktop-vm.txt`.
3. After the first stage-1 receipt, tune the host lab (Linux container
   netns vs two-guest slirp) for the peer and the direct/roaming checks, then
   wait for the Workstation build window for stage 2.
