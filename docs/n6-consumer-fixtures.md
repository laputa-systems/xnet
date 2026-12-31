# N6 consumer fixtures: real isolated boxes, stats and Laputa with rollback

Case `N6-F-UNIT-002` — N6 exit evidence "real isolated boxes, stats, Laputa
consumer fixtures with rollback". Design authority: [docs/roadmap.md](roadmap.md)
N6 exit evidence and the architecture boundary "boxes owns provisioning, stats
owns telemetry, Laputa owns generation activation and recovery; xnet owns
identity, connectivity and policy".

Status (2026-12-29): **`N6-F-UNIT-002` passing** — stats, boxes and the
Laputa generation fixtures plus an installed-VM Laputa generation rollback run
(receipt `dev/n6/consumers/receipts/laputa-vm-rollback.txt`, 73 PASS / 0 FAIL
drill checks and 7/7 host checks over six boots of the x86_64
`qemu-workstation` installed disk). Lab-only fixtures in `integrations/n6/`
and `dev/n6/vm/` with receipts in `dev/n6/consumers/receipts/`. Consumer
repositories were read only; no consumer change is made here. Production
migration (Tailscale displacement) is out of scope. The fixture harnesses are
disposable and never change host routes, DNS, defaults or enrollment of a real
host.

| Fixture | Fixture kind | What runs | Receipt |
| --- | --- | --- | --- |
| stats | container netns (pinned `xnet-netns:alpine3.25-n3`, `--network none`) with the real xnet SDK named stream (`src/sdk/sdk.xsh`) | stats-style STB2/STA2 producer and collector over an authenticated named stream, config-generation rollback, cap refusal, bounded backpressure, underlay zero plaintext | `dev/n6/consumers/receipts/n6-consumers.txt` |
| Laputa generation | generation activation record model + xnet service running from selected generation directories (same container harness) | `laputa_generation.xsh` (model of `laputa-generation`) drives activate → confirm → deliver → rollback → boot → confirm, xnet service restored from `gen-1`; unconfirmed rollback returns to current | `dev/n6/consumers/receipts/n6-consumers.txt` (section `laputa generation fixture`) |
| Laputa installed-VM rollback | installed Laputa x86_64 disk under QEMU/KVM: one alpha VM over one qcow2 overlay + persistent OVMF vars, gen-2 bundle read-only on `/dev/vdc`, beta as a stable gen-1 peer VM | laputa's generation hook (`02-installed-generation-proof.boot`) drives `activate` / `report` / `confirm,rollback` / `confirm` across six alpha boots A–F; `dev/n6/vm/guest/rollback-drill.xsh` checks the settled generation record, the packaged xnet daemon of the running generation under xinit, controller sync, direct path, UDP+TCP echo and enrollment persistence; the same drill also ran on the `qemu-maintained` x86_64 rollback pair | `dev/n6/consumers/receipts/laputa-vm-rollback.txt`, `dev/n6/consumers/receipts/laputa-vm-rollback-maintained.txt` |
| boxes | **real boxes**: `bin/boxes new n6xnet --template container` (ctrs engine on Threadripper) in a scratch `BOXES_DATA` | xnet payload staged inside the box, device `bx` enrolled, named services reached in both directions over the relay, rollback = revoke + `boxes rm --discard` + `boxes new` + re-enroll with new keys | `dev/n6/consumers/receipts/n6-consumer-boxes.txt` |

## Measured evidence (2026-12-29)

- `dev/n6/consumers/receipts/laputa-vm-rollback.txt` — installed-VM generation
  rollback, 73 PASS / 0 FAIL drill checks (alpha 10 + 11×5, beta 8) and 7/7
  host console marker checks (x86_64 `qemu-workstation`, laputa 354b1774, PR
  laputa#300 `64c2ae9a`; gen-1 disk sha256 `2e9a3de2…` 19,906,166,784 B, gen-2
  bundle ext4 sha256 `3556f9a1…` 3,399,483,392 B; threadripper KVM, QEMU
  11.1.4, 4G, `smolrunners-launcher` 5500M admitted). One alpha VM over one
  qcow2 overlay with a persistent OVMF vars file (`-drive
  if=pflash,…,unit=1,file=vars-alpha.fd`, no `snapshot=on`), proof disk
  `/dev/vdb`, gen-2 bundle read-only `/dev/vdc`, SMBIOS `laputa.cmdline-extra`
  carrying `LAPUTA_GENERATION_BUNDLE_DISK=/dev/vdc` and each boot's
  `LAPUTA_GENERATION_PROOF` action; beta is a stable gen-1 peer VM (enrolls
  once, echo servers UDP/TCP 9821/9822). Boots: **A** `activate` → gen-1
  `fffb5cae…` on `/dev/vda3` (xnet 0.1.0-1 daemon `835038f9…`), alpha enrolled,
  pending gen-2 after 0 boots; **B** `report` → gen-2 candidate `969e0c66…` on
  `/dev/vda4` (xnet 0.1.0-2 daemon `6fa2a9df…`), `LAPUTA_GENERATION_ATTEMPT 1`,
  current gen-1, pending gen-2 after 1 boots, not confirmed; **C** `report` →
  `LAPUTA_GENERATION_FELL_BACK fffb5cae…`, pending none, failed gen-2 after 1
  boots, gen-1 daemon `835038f9…` restored; **D** `activate` → pending gen-2
  after 0 boots; **E** `confirm,rollback` → `ATTEMPT 2`, gen-2 confirmed
  current, gen-1 boots next once, pending gen-1 after 0 boots, daemon
  `6fa2a9df…`; **F** `confirm` → `ATTEMPT 3`, gen-1 current, fallback gen-2,
  pending none, daemon `835038f9…`. Every boot passed package/daemon pin, xinit
  supervision (`/sys/fs/cgroup/xinit/xnet`), controller sync generation 2 peers
  1 path direct, and UDP+TCP echo; boots B–F passed `enrollment-persist`
  `enrolled_this_boot=no invite_absent=yes state_preserved=yes` (no re-enroll;
  `/etc/xnet/agent.json` and `/var/lib/xnet` live on the shared STATE
  partition). The same drill passed on the `qemu-maintained` x86_64 rollback
  pair (`dev/n6/consumers/receipts/laputa-vm-rollback-maintained.txt`,
  gen-1 `fc107de3…` disk sha256 `46f9be72…` 3,800,039,424 B, gen-2
  `a9bbdaa9…` bundle `8da3d731…` 580,911,104 B; 73 PASS / 0 FAIL + 7/7 host
  checks, 1536M guest). Driver: `sh dev/n6/vm/run.sh lab3-stage|lab3-run` with
  `dev/n6/vm/guest/{rollback-setup,rollback-drill}.xsh` (see
  [dev/n6/vm/README.md](../vm/README.md)).
- `dev/n6/consumers/receipts/n6-consumers.txt` — 26 PASS / 0 FAIL / 16 SETUP
  (container `xnet-netns:alpine3.25-n3`, Linux 7.3.9 x86_64, pinned xsh sha256
  `59f9f345…`): gen-2 upload 465 B / 17 B ack accepted 16 samples; cap 4,096 B
  refused a 4,877 B batch with `sent=0`; rollback to gen-1 config delivered 465
  B / 17 B accepted 16 with collector ledger for both generations; 1 MiB
  nonconforming backlog delivered all bytes with `blocked=12`, SDK peaks
  `max_outbound=131072`, `max_local_pending=0`, `max_inbound=65536`,
  `max_target_pending=4096`; direct underlay capture 1,307 packets /
  1,188,455 B with neither stream nor backlog marker present, while the
  plaintext control capture showed the marker (24 packets); Laputa generation
  model: gen-2 confirmed and delivered, rollback → boot gen-1 → service
  restored and delivered (ack gen 1 accepted 16) → confirm (running=current=
  gen-1, fallback=gen-2), unconfirmed rollback returns to gen-1.
- `dev/n6/consumers/receipts/n6-consumer-boxes.txt` — 20 PASS / 0 FAIL / 9
  SETUP (Threadripper host, boxes 0.4.0, real container template): environment
  `bca8b3f7c5c136ce` provisioned with the xnet payload inside; `bx` enrolled
  (gen 2 peers 1), policy allows alpha→bx 7020 and bx→alpha 7021; alpha→box
  relay stream `outcome=done transport=relay bytes_tx=4096 bytes_rx=4096`
  echo match, box→alpha `bytes_tx=2048 bytes_rx=2048` echo match after relay
  grant refresh; rollback revokes `bx`, refresh generation 3 peers 0, `boxes
  rm --discard` removes the environment (`inspect exit=1`), alpha connect is
  `sdk-denied reason=unknown-peer`, fresh environment `2328e112d6497ace`
  re-enrolls `bx` (v4 100.64.0.3, new keys), alpha map digest changes
  `30c59d37…` → `37ae24b0…`, and the named service serves 4,096 B again.

## Consumer attachment points (read-only survey)

Pinned consumer revisions surveyed on 2026-12-29:

| Repository | HEAD |
| --- | --- |
| `joshuarli/boxes` (`~/repos/boxes`) | `4bab95ec34fcb95eb3da4512a168c9ebf73ef85b` |
| `joshuarli/stats` (`~/repos/stats`) | `70cea2d0912179710b9f19bd083e7828fb253252` |
| `laputa-systems/laputa` (`~/repos/laputa-systems/laputa`) | `2b43cfeb56209fbd7570b47492734da08fcf371b` |

### boxes — provisioning and isolation

- `bin/boxes new NAME --template container` creates a named environment from
  `templates/container.toml` (`isolation = "container"`, image
  `ghcr.io/joshuarli/musl-toolchain@sha256:c0219cb1f54adf5f28879ca646b21363ef2a0aefcd0b5d08654712ef061454c6`,
  Alpine with Git, Clang, Make, CMake, curl and Python). On Linux with a
  running `ctrs` engine (Threadripper) the box is an unprivileged container
  (uid 1000 `boxes`, `/workspace` and its home persist, the container is remade
  when stopped). `bin/boxes inspect NAME` prints `id`, `isolation`, `state`,
  `workspace` (host path), `address` (ctrs container IP). `bin/boxes exec NAME
  -- CMD` runs a command, passes stdin, and `--detach` runs a job that outlives
  the terminal; `bin/boxes rm NAME [--discard]` removes the environment and
  refuses when the workspace holds work that is not committed and pushed unless
  `--discard`; `bin/boxes doctor --json` currently checks only `ssh` (ctrs is
  exercised by the container template itself).
- Touchpoint used by the fixture: real box provisioning with a scratch
  `BOXES_DATA`; the xnet payload (pinned Linux `xsh`, `src/`, `integrations/`,
  `dev/n6/sdk/`) is staged into the box's home over `boxes exec` stdin, the box
  enrolls as the rootless SDK device `bx` (no TUN, no root, no netlink — a box
  container has no capabilities for kernel WireGuard), refreshes its public
  SDK state and runs `sdk listen`/`sdk connect` as jobs. Because the box has no
  route into a lab peer's network namespace, the fixture carries the named
  stream over the TLS relay (both boxes and host reach the relay at the ctrs
  gateway); direct UDP is covered by the SDK case's netns harness.
- Rollback semantics: **destroy and reprovision the box.** The fixture revokes
  `bx` on the controller (`controller.xsh revoke --device bx`), destroys the
  box (`boxes rm --discard`), proves the revoked peer is gone from alpha's
  refreshed map and the named service is refused, then provisions a fresh box
  (`boxes new`), reinstalls the payload and agent config, invites and enrolls
  `bx` again (new control and WireGuard keys; alpha's `map.bin` digest must
  change) and proves the named service serves again.

### stats — telemetry producer and collector

- `docs/integration.md` owns the service contract: application telemetry posts
  batches to `/ingest/observe/v1/:service/batches`, while host telemetry is
  separate (`docs/integration.md` §2): the agent posts binary frames to
  `/ingest/v2/batches` with its own host token and `docs/binary-ingest.md`
  describes the v2 STB2 batch / STA2 acknowledgment format, the 15 s sample
  cadence, two samples per upload (16 for a backlog), the 16-sample and
  65,536-byte caps, and why there is no JSON fallback.
- `agent/src/transport.rs`: `INGEST_PATH = "/ingest/v2/batches"`,
  `HttpTransport::prepare` encodes with `wire::encode_batch(..., MAX_BODY)`,
  `deliver` posts binary bodies and decodes the binary ack. `agent/src/config.rs`
  requires an `https://` endpoint and an `uploadIntervalMs` in
  `10000..=3600000`; there is one agent config file, no generation directory
  or rollback primitive. Golden frames live in `fixtures/v2/frames/` and the
  agent tests (`agent/src/transport.rs` tests) cover encode/ack behavior.
- Natural xnet touchpoint: the telemetry upload is one authenticated,
  confidential request/ack exchange per batch. The fixture models that exchange
  over an xnet SDK named stream (`stats-ingest`, policy port 7010) instead of
  HTTPS: `integrations/n6/stats_wire.xsh` defines an STB2-style batch and
  STA2-style ack (magic, version, generation, seq, 16-byte host id, tag,
  24-byte samples, 65,536-byte cap, 1,000-sample bound), not byte-compatible
  with stats' full sample schema; the producer enforces the configured cap
  before writing (`stats_upload_over_cap_refused_locally`), and ack acceptance
  requires the batch's generation and sequence and every sample accounted for
  (`ack_matches_upload`), so a stale-generation ack after rollback cannot be
  mistaken for delivery.
- Rollback semantics: **revert the agent/collector config generation.** The
  fixture deploys `current = config-gen-2` (`generation=2`,
  `upload_interval_ms=15000`, `max_batch_bytes=4096`) with `previous =
  config-gen-1` (`generation=1`, `upload_interval_ms=30000`,
  `max_batch_bytes=65536`); after the gen-2 collector stops with its counts
  settled, the fixture swaps `current`/`previous` (rollback), restarts the
  collector and the SDK named-service listener from the previous config and
  proves a fresh stream session, a matching gen-1 ack and the collector ledger
  evidence for both generations.
- Bounded backpressure: a deliberately nonconforming 1 MiB backlog upload to a
  delayed-draining collector (`--raw-drain --delay-ms 600`) measures the
  producer blocking (`blocked > 0`) and the SDK listener/client window bounds
  (`max_inbound <= 65536`, `max_outbound <= 131072`, `max_local_pending <=
  65536`, `max_target_pending <= 65536`); the conforming producer's 65,536-byte
  cap is refused locally before the wire.

### Laputa — generation activation and recovery

- `docs/INSTALLER.md` "Activation" and `guest/laputa-generation.xsh`:
  `laputa-generation status | activate BUNDLE | confirm | rollback` operate on
  the installed disk's activation record in the state partition's
  `generations/` directory under one exclusive lock (`system/activation.xsh` is
  the only state machine; `system/installed_activation.xsh` implements
  `activate_bundle`, `confirm_running`, `roll_back`). An unconfirmed candidate
  boots once and the next boot returns to the confirmed generation; `confirm`
  makes it current and keeps the old current as fallback; `rollback` abandons
  a candidate or stages the retained fallback for one boot, which itself needs
  confirm. A generation is identified by the digest of its receipt and kernel;
  `activate` refuses a candidate whose receipt declares another state format,
  checks the bundle's `SHA256SUMS`, writes the non-running slot and reads it
  back. `system/upgrade_drill.xsh` exercises activate/confirm/rollback on a
  disk.
- xnet's stage-2a/2b receipts (`dev/n6/vm/receipts/laputa-stage2a-qemu-maintained.txt`,
  `dev/n6/vm/receipts/laputa-workstation-stage2-x86_64.txt`) are the installed
  Laputa VM evidence that the packaged xnet runs as a normal Laputa package
  under the confined xinit service `xnet` (enrolment persisted across reboot,
  SSH and Git over xnet). They are single-generation boots; the installed-VM
  generation rollback is now `dev/n6/consumers/receipts/laputa-vm-rollback.txt`,
  run with laputa's generation enabler (PR laputa#300 `64c2ae9a`): the gen-1
  installed disk + gen-2 bundle carry xnet 0.1.0-1 and xnet 0.1.0-2, and the
  six-boot A–F drill above swaps the packaged daemon per running generation
  while the STATE partition keeps enrollment and config.
- Fixture (`integrations/n6/generation_record.xsh`,
  `integrations/n6/laputa_generation.xsh`): the activation record rules are
  modeled and unit-tested (`tests/integrations/n6_rollback.xsh`); the
  container harness creates generation directories `gen-1` and `gen-2` (each
  carrying a copy of the xnet sources and its own stats config generation),
  confirms `gen-2`, delivers a batch through the xnet SDK service started from
  `gen-2`, then stages `rollback`, boots `gen-1`, restarts the xnet service
  from `gen-1`, delivers a batch with a gen-1 ack, confirms the rollback
  (`current=gen-1`, `fallback=gen-2`) and checks that an unconfirmed rollback
  returns to the confirmed generation. Label: **generation-model fixture**, not
  an installed VM run.
- Rollback semantics in an installed VM: `laputa-generation rollback` (or
  `activate PREVIOUS_BUNDLE`) + reboot; the early boot hook settles the record
  (`LAPUTA_GENERATION_FELL_BACK` if a candidate was not confirmed), then
  `laputa-generation confirm` keeps the rolled-back generation; xnet's service
  is the image's xinit unit `xnet`, so restoring the generation restores the
  packaged xnet daemon, its durable `/var/lib/xnet` state (enrolment persisted)
  and the narrow firewall rules. Run on the x86_64 `qemu-workstation` installed
  disk: `dev/n6/vm/run.sh lab3-run` (driver and lab steps in
  [dev/n6/vm/README.md](../dev/n6/vm/README.md)); the same drill passed on the
  `qemu-maintained` x86_64 rollback pair (`laputa-vm-rollback-maintained.txt`,
  gen-1 `fc107de3…` ↔ gen-2 `a9bbdaa9…`, 73 PASS / 0 FAIL + 7/7 host); the
  proof-disk setup removes its own
  `/usr/lib/laputa` copy at the end of each boot so laputa's saved-file check
  passes, and the LAN between alpha and beta is a connectionless QEMU `dgram`
  netdev so it survives alpha's quit/relaunch while beta stays up.

### Maintained images with system XSH, 2026-12-31

The [installed rollback receipt](../dev/n6/consumers/receipts/laputa-vm-rollback-maintained-system-xsh.txt)
records the x86_64 KVM run on threadripper with the package recipes from
[Laputa #296](https://github.com/laputa-systems/laputa/pull/296) and
[#300](https://github.com/laputa-systems/laputa/pull/300). Both images use
`/usr/bin/xsh`. All 73 guest and seven host checks passed. Alpha ran generations
1, 2, 1, 1, 2, 1 on one persistent overlay while beta stayed up. This covers
automatic fallback and an explicit rollback after confirmation.

For `lab3-all`, use the installed generation IDs from the receipt and supply
both independent system XSH digests. Laputa derives each installed ID from
the hashes of `generation.json` and `vmlinuz`. Supplying the manifest IDs
instead failed the identity check on the first attempt.

Two complete runs passed. On the first, boot F took 43,554 ms to reach a
direct path. On the repeat, boot D took 42,352 ms to report a direct path
and another 25,816 ms for UDP and TCP echo to pass on attempt 12. The
rollback checks establish eventual recovery. Latency remains an open concern.

## What runs entirely in this repository / lab, and what needs consumers

| Fixture | In-repo/lab now | Needs a consumer change (ask, not made) |
| --- | --- | --- |
| stats | Real xnet SDK named stream in netns; STB2/STA2-style model wire (`integrations/n6/stats_wire.xsh`), producer (`stats_producer.xsh`), collector (`stats_collector.xsh`), generation rollback, cap, backpressure and underlay capture checks | stats owner: (1) an agent transport that accepts an xnet SDK named stream (endpoint scheme such as `xnet-sdk://<device>/<service>`, or a local unix-socket proxy endpoint allowed by `config.rs`, which today requires `https://`); (2) a documented agent config generation/rollback mechanism (e.g. versioned config files with a previous pointer and a rollback verb) — today there is one config file; (3) optional: export the golden STB2 frames (`fixtures/v2/frames/`) or a stats CLI/decoder for byte-exact fixture wire reuse; (4) a lab ingest endpoint reachable over the SDK named stream (or an agent `--deliver-to` test mode) so a stats-owned collector can be the fixture target instead of the model collector |
| Laputa | Activation record model + service restore drill in the netns harness; installed-VM generation rollback on the `qemu-workstation` x86_64 installed disk (gen-1 disk + gen-2 bundle, six boots A–F, daemon pin swapped per generation); installed-VM stage-2a/2b receipts; unit tests of the record state machine | Laputa owner: delivered by PR laputa#300 `64c2ae9a` (generation proof hook `02-installed-generation-proof.boot` + bundle); remaining optional asks: (1) compose `laputa-net-ipv6` into `qemu-workstation`/`qemu-developer` (the lab sets `disable_ipv6=0` at runtime); (2) confirm the daemon-side probe-RTT fix is in the shipped xnet package (gen-2 `285fb1c` includes it; stage-2b gen-1 `d910aac` needed the unit tick-ms 200 workaround, now shipped as tick_ms=200 in unit `d5aac180`); (3) optional: run the same lab3 drill on the `qemu-maintained` rollback pair for a second-profile receipt |
| boxes | Real boxes on Threadripper: image digest already present locally, `bin/boxes` works with the ctrs engine; payload staging, enroll, bidirectional named streams over relay and destroy/reprovision rollback all run against the unmodified boxes CLI | boxes owner: optional only — (1) `bin/boxes doctor --json` could report the `ctrs` engine check that the container template actually requires (today it reports ssh only); (2) a documented box template or profile for an xnet payload (pinned xsh + sources) so a box can `boxes new --template xnet` instead of staging over `exec` stdin; no blocking change for this fixture |
| xnet | Rootless SDK named streams (`src/sdk/sdk.xsh`), relay, controller/revoke/re-enroll, enrollment, policy, receipts in `dev/n6/consumers/receipts/` | none for this case; direct-path and kernel-WireGuard dataplane evidence stays in `N6-F-UNIT-001`/`N6-F-UNIT-003`/`N6-F-UNIT-005` |

## Exact reproduction

```sh
# stats + Laputa generation fixture (container netns on Threadripper)
xsh integrations/n6/run-host.xsh            # receipt dev/n6/consumers/receipts/n6-consumers.txt

# real boxes fixture (Threadripper host, real ~/repos/boxes, scratch BOXES_DATA)
xsh integrations/n6/boxes-host.xsh          # receipt dev/n6/consumers/receipts/n6-consumer-boxes.txt

# installed-VM Laputa generation rollback (threadripper KVM, six alpha boots A–F)
XNET_VM_HOST=threadripper XNET_VM_XNET_COMMIT=285fb1c \
  sh dev/n6/vm/run.sh lab3-run   # receipt dev/n6/consumers/receipts/laputa-vm-rollback.txt
# optional second profile (qemu-maintained x86_64 rollback pair, same driver)
XNET_VM_PROFILE=qemu-maintained XNET_VM_HOST=threadripper \
  sh dev/n6/vm/run.sh lab3-run   # receipt dev/n6/consumers/receipts/laputa-vm-rollback-maintained.txt
# pure fixture logic
xsht test tests/integrations/n6_stats.xsh tests/integrations/n6_rollback.xsh
```

Direct in-container run under the pinned pair:
`dev/check-runtime.xsh`/`dev/check-lock.xsh` guard the pins; the container is
`xnet-netns:alpine3.25-n3` (Alpine 3.25.1, Linux 7.3.9) with `--privileged
--network none`. The boxes fixture runs with `XSH_BIN` = the pinned Linux
`xsh`, `XNET_ROOT` = the staged repository, `BOXES_REPO=~/repos/boxes` and a
disposable `BOXES_DATA` under `.work/tmp/`; it removes its box when finished.

## Boundaries and residuals

- Everything here is lab-only: no production defaults, no host routes/DNS,
  no Tailscale changes, no consumer repository commits.
- The stats fixture wire is a model of the stats contract shape, not stats' own
  binary format; byte-exact stats STB2/STA2 evidence is listed as a consumer
  ask.
- The Boxes fixture uses the rootless SDK named stream over the relay (a box
  container has no TUN or netlink capability); the kernel WireGuard meshed
  dataplane is covered by the installed-VM stage-2 receipts and the netns
  harnesses, not re-run inside a box.
- The installed-VM rollback runs one alpha VM (the single-VM rollback) with a
  stable gen-1 beta lab peer; desktop session, SSH, Git, DNS and roaming are
  not re-run in its boots (the stage-2b receipt covers them). The container
  Laputa fixture remains as the activation state machine unit/section model.
- The direct underlay capture checks the stream marker and backlog marker are
  absent from the SDK's UDP traffic while a plaintext control marker is visible
  in a second capture (proves the capture path is live).
