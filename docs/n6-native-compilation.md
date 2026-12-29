# N6 native compilation: reachable closure and XSH contract (`N6-B-UNIT-002`)

Specification for xnet's side of owner steering `2f2e5944` direction 1
([docs/n5-n6-plan.md](n5-n6-plan.md) section 4a): XSH native compilation must
produce specialized native executables carrying only the functionality xnet's
reachable code needs, rather than shipping the generic ~31 MB XSH runtime.
This document defines the reachable closure, the XSH capabilities the compiled
binaries require, the specialization contract xnet asks of XSH, the gates (the
`N5-E-BENCH-002` numbers, not relaxed) and the verification/measurement plan.

Status: **spec + closure manifest (2026-12-28)**. No compiled xnet binary
exists yet; `N6-B-UNIT-002` remains `planned` until the XSH compiler side
delivers an artifact that passes the gates. xnet does not edit XSH; asks are
recorded in [XSH asks to relay](#xsh-asks-to-relay) and the lane report.

Boundaries: lab-only; no production defaults; no live host enrollment, routes
or DNS; no consumer repository edits.

## 1. Measured baseline (interpreted closure)

From the N5 deployed-closure receipts (`dev/n5/closure/receipts/`, pinned XSH
`release-34d13701b43f9850420efc98e68b0f87bec74565`, keytool removed in
`N6-B-UNIT-001`):

| Target | Deployable closure | vs 2 MiB target (2,097,152 B) | Runtime only | Source (`src/`) | Adapter |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86_64-linux-musl | **52,277,612 B** | **24.93×** | 31,262,568 B | 616,804 B | 20,398,240 B |
| aarch64-linux-musl | **45,041,428 B** | **21.48×** | 24,619,848 B | 616,804 B | 19,804,776 B |
| macOS arm64 (reference) | 24,502,068 B (+5,953,072 B OpenSSL dylibs) | 11.68× (14.52×) | 23,847,904 B | 616,804 B | 37,360 B |

- **Idle private memory** (`idle-memory.txt`, target 5,242,880 B): adapter
  **PASS** (2,015,232 B Pss x86_64; 1,761,280 B arm64; 2,211,840 B RSS macOS);
  XSH runtime idle loop 21,688,320 B (4.14×), relay 28,659,712 B, controller
  34,021,376 B (x86_64), all over target. No unified node daemon exists yet.
- **Direct throughput** (`direct-throughput.txt`, target ≥95% of kernel
  WireGuard direct): PASS in the lab condition at matched offered rate
  (1200 B×2000 101.06%, 1200 B×20000 100.24%, single-host in-container
  veth/bridge, paced at ~170 Mbps offered). Unpaced/line-rate throughput is
  unmeasured and is added to the N6 gate below.
- **Adapter** (`native/adapter/adapter.c`, 1,125 lines + `relay_frame.h`, 152
  lines): C program providing direct UDP forwarding and a TLS relay client
  (`SSL_connect`/`SSL_read`/`SSL_write`), spawned per peer by the node; it does
  not open a TUN device (kernel WireGuard owns `wg0`). On Linux it is built
  `-static` with static OpenSSL (`build.sh`), which accounts for nearly all of
  its 20.4 MB; on macOS it is 37,360 B dynamic plus Homebrew OpenSSL dylibs.
  The static adapter alone is 9.7× the 2 MiB budget.

## 2. What XSH provides today (read-only survey, 2026-12-28)

Surveyed the local XSH checkout at `34d13701b43f9850420efc98e68b0f87bec74565`
(equal to xnet's pin) and the pinned release pair via `xsht api` / help.

### 2.1 Existing native compilation path

- **Command**: `cargo dev native PROGRAM.xsh [--out FILE]` (`dev/main.xsh` line
  212 "native" dispatch; `dev/native.xsh`). It builds one static executable of
  one XSH program; no product enables the feature (`Cargo.toml`: feature
  `native-lex` off by default; the comment at `Cargo.toml:124` says "The native
  compilation experiment; no product enables its feature").
- **Build steps** (`docs/roadmap.md` "The first native program" starting line
  2026; `dev/native.xsh`):
  1. `native-lex package PROGRAM work` (`experiments/native-lex/main.rs`
     `package`; `start.rs` `package`) prepares the program with the real
     loader/checker/lowering/full verifier, using `CliLowering::EveryEntry`, and
     writes the prepared image, the source map and the translated Rust.
     `Evaluator::native_parts` (`experiments/native-lex/runtime.rs:1388`)
     refuses a partial image: the image is `PreparedImageSelection::WholeEntry`.
  2. `cargo build --features native-lex --bin native-program` compiles
     `experiments/native-lex/program.rs` with `XSH_NATIVE_PROGRAM=work`; the
     executable embeds `compiled.rs`, the image bytes and the full sources
     (`Embedded` in `experiments/native-lex/start.rs`), and links the **whole**
     `xsh` runtime crate with default features (`allocator-bun`, `native-tests`,
     `net`, `ssh`, `tools`).
  3. At run time the executable starts like `xsh`, restores the embedded source
     map, verifies the image in full, and interprets it; functions with
     translated natives run in place of their bodies.
- **Translator coverage** (`experiments/native-lex/translate.rs`, 2,724 lines):
  pure functions only. A function is native only if the translator covers it
  and everything it calls; a function that performs an effect is refused so the
  interpreter performs all effects in order; recursion, module-level captured
  variables, `UInt` parameters/results/fields and rest parameters are refused
  (`docs/roadmap.md` lines 2054-2064; refusal list in `translate.rs`). The
  entry point and module bodies stay interpreted. Compiling xnet therefore
  yields no native main loop, no effectful socket/TLS/fs/sqlite code, and no
  runtime size reduction.
- **Reachability pruning that exists**: `src/runtime/eval/lower/reachable_imports.rs`
  prunes unreachable imported functions for the selected CLI entry during
  lowering/verification (roadmap line 1411, landed `44ca3cb0c`..`f78486b08`).
  That is semantic lowering/verification pruning, not link/runtime trimming:
  the native package uses `CliLowering::EveryEntry` and the whole-entry image.
- **Runtime composition**: `src/modules/mod.rs` compiles every standard module
  unconditionally; `src/stdlib.rs` embeds XSH stdlib sources compiled into the
  binary (`hash`, `json`, `process`, `sqlite`, `template`, `tui`, `unix`, plus
  `stdlib.git`/`stdlib.redact` libraries). Cargo features only cover
  `allocator-bun`, `native-tests`, `net`, `ssh`, `tools`, `benchmark`,
  `native-lex` (`Cargo.toml:35-42`); there is no per-program module trimming or
  deployment-only build profile.
- **Tooling surface detected on the pinned release**:
  - `xsh --help` has only `xsh SCRIPT`, `--startup`, `--version`; no compile or
    build subcommand.
  - `xsht --help` has `check`, `fmt`, `lint`, `ast`, `module-graph`, `surface`,
    `highlight`, `desugar`, `grammar`, `profile`, `trace`, `api`, `ir-tags`,
    `test`, `grep`, `refactor`; no compile/build command.
  - `xsht api summary` (pinned): 45 standard modules, 587 module functions,
    299 methods (30 receivers), 111 records, 1,189 queryable items.
  - `xsht api search:compile` returns only `regex.compile` and
    `sqlite.check`; `xsht api search:native` returns test/inventory language
    items, no compiler API.
  - `xsht module-graph --root DIR --entry MODULE...` resolves the import graph
    of entry modules to JSON (`standard`/`library`/`file` resolution). It is an
    import-graph tool only: no function reachability, capabilities or binary.
- **Roadmap position** (`docs/roadmap.md`): campaign "native compilation" at
  line 1744; native `lex` results at line 1919; first native program at line
  2026; translator next steps at lines 2165-2176 (four constructs, proof beside
  the embedded image, recursion); sequence step 6 "Expand deployment: complex
  resources, dynamic modules, standalone binaries and runtime trimming" at
  line 2189. `xsht compile --explain` is listed as a desired diagnostic (line
  ~2208) but does not exist.
- **XSH tickets relevant to xnet** (`TODO.md`): `XSH-719` P1 line 24
  `linux.tun_open`; `XSH-722` P2 line 35 TLS client certificates in
  `tls_accept`; `XSH-723` P3 line 45 IPv6 address helper. `XSH-720`
  (Ed25519 public/sign) and `XSH-721` (X25519, ChaCha20-Poly1305, XChaCha) are
  not in `TODO.md`: they shipped in `release-34d13701` and xnet qualified them
  in `dev/n6/keytool-convergence/receipts/probe-34d13701.txt`.

### 2.2 What the XSH captain must add for xnet

1. Whole-program compilation of effectful code: entrypoint and module bodies,
   effectful calls (`net`, `fs`, `sqlite`, `process`, `linux`, `tls_*`,
   `unix.*`), loops, recursion, errors/`Result`, `defer`, deadlines/signals.
2. Dependency-closure specialization: link only the reachable xnet modules (or
   the per-binary subset) plus their transitive XSH standard modules, embedded
   stdlib sources and runtime services; omit everything else.
3. Runtime trimming: drop tooling (`xsht`/checker/linter/fmt/profile/trace/api/
   codec/archive/tui/ssh/tools), unreachable standard modules, unused embedded
   stdlib, and (where feasible) the interpreter/image verifier/prepared cache
   from the shipped binary, to meet the 2 MiB and 5 MiB gates.
4. A manifest/entrypoint-driven build interface with size and closure reports,
   deterministic reproducible output, and cross-target Linux static musl
   builds (x86_64/aarch64; optionally macOS) without OpenSSL.

## 3. Reachable-closure manifest (xnet deliverable)

Generator: `dev/n6/native-compile/closure.xsh`; committed manifest:
`dev/n6/native-compile/closure.json`.

```sh
D=.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565
"$D/xsh" dev/n6/native-compile/closure.xsh                  # manifest on stdout
"$D/xsh" dev/n6/native-compile/closure.xsh --check          # compare committed copy
"$D/xsh" dev/n6/native-compile/closure.xsh --entry PATH...  # custom entrypoints
```

- Run from the repository root. It statically walks column-0 `use` statements
  across `src/**/*.xsh` (51 modules), resolves dotted xnet names to
  `src/<path>.xsh`, and reports every non-xnet module as an XSH capability.
  Tests, `dev/`, `integrations/` are excluded (not shipped).
- The default entrypoint set is `src/node/daemon.xsh`, `src/node/agent.xsh`,
  `src/node/node.xsh`, `src/path/agent.xsh`, `src/control/controller.xsh`,
  `src/relay/relay.xsh`. All six entrypoints are present (`pending_entrypoints`
  is empty since the unified daemon landed on main `f20a5cd`). When an entry or
  a reachable module changes, `--check` fails until `closure.json` is
  regenerated and reviewed.
- Output is deterministic: keys and lists sorted, `json.encode(..., pretty:
  true)` sorts object keys; module lines are newline counts (matching
  `wc -l`), bytes are file sizes on disk. Manifest fields: `schema_version`
  (1), `generator`, `entrypoints`, `pending_entrypoints`,
  `reachable_modules` and `unreachable_modules` (each `{path, lines, bytes}`),
  `xsh_modules` (`{name, used_by, symbols}`), `xsh_method_calls` (`{name,
  used_by}`), and `totals` (`{reachable, unreachable, all}`, each `{modules,
  lines, bytes}`). Compatibility rule: readers reject any `schema_version`
  other than 1; unknown fields are ignored; new fields are additive.
- Exit status: 0 success or matching `--check`; 1 stale or missing committed
  manifest, or a missing default entrypoint; 2 invalid usage or an `--entry`
  path that is not a module under `src/`.
- `--check` is the anti-rot self-check: it compares the emitted manifest byte
  for byte with the committed `closure.json` and exits non-zero when stale
  (regenerate with `... closure.xsh > dev/n6/native-compile/closure.json`).
- Cross-check: the pinned `xsht module-graph --root src --entry node/agent.xsh
  --entry node/node.xsh --entry path/agent.xsh --entry control/controller.xsh
  --entry relay/relay.xsh` matched the five-entry manifest (38 modules at the
  time of recording; the six-entry manifest adds `src/node/daemon.xsh`,
  `src/node/daemonlib.xsh`, `src/node/agentlib.xsh`, `src/discovery/probe.xsh`
  and resolves all 13 non-file imports as `standard` modules).

### 3.1 Current manifest summary

- Total `src/` universe: **51 modules, 17,897 lines, 696,496 B**.
- Reachable from the default entrypoints: **42 modules, 16,655 lines,
  651,954 B** (93.6% of source bytes; regenerated after the daemon and relay changes).
- Unreachable from the default entrypoints: **9 modules, 1,242 lines,
  44,542 B**.
- XSH capabilities: **13 standard modules**, **17 receiver method names**
  discovered textually (see section 4).

Update 2026-12-29 (`N6-B-UNIT-003`): `src/adapter/loop.xsh` joined the default
entrypoints, so the manifest now reads total **53 modules, 19,316 lines,
744,445 B**, reachable **44 modules, 18,074 lines, 699,903 B** (including
`src/adapter/loop.xsh` 29,961 B and `src/adapter/looplib.xsh` 11,368 B),
unreachable 9 modules. The manifest also carries an `adapter_retirement` ledger:
retiring the native adapter removes 20,398,240 B (x86_64) / 19,804,776 B
(aarch64) from the Linux closure once XSH adapter parity is accepted; the macOS
adapter stays for its separate utun work.

### 3.2 Entrypoints, shipped binaries and reachable sets

Per-entrypoint closure (from `closure.xsh --entry <path>`). The unified node
daemon (`src/node/daemon.xsh`) folds the node agent CLI, node static CLI and path
agent logic into one process; the controller and relay remain separate services.
`src/policy/apply_firewall.xsh`, `src/dns/server.xsh`, `src/discovery/stun_service.xsh` are
harness/dev services, not shipped binaries, and are not default entrypoints.

| Entrypoint | Binary role | Reachable modules | Lines | Bytes | XSH modules (manifest) |
| --- | --- | ---: | ---: | ---: | --- |
| `src/node/daemon.xsh` | **node daemon** (continuous supervisor: sync, rotation, relay, path discovery, adapters) | 26 | 11,328 | 441,673 | bytes, crypto, fs, hash, io, json, linux, net, process, random, time, unix |
| `src/node/agent.xsh` | node agent CLI (enroll/sync/rotate/status) | 20 | 8,229 | 323,894 | bytes, crypto, fs, hash, json, linux, net, process, random, time, unix |
| `src/node/node.xsh` | static node CLI (up/down/status) | 8 | 3,458 | 140,459 | bytes, crypto, fs, json, linux, process, time, unix |
| `src/path/agent.xsh` | path agent CLI | 9 | 2,483 | 105,079 | bytes, crypto, fs, io, json, net, process, random, time, unix |
| `src/control/controller.xsh` | controller admin + serve service | 17 | 6,327 | 259,102 | bytes, crypto, fs, hash, json, net, random, sqlite, time, unix |
| `src/relay/relay.xsh` | relay service | 12 | 2,858 | 127,441 | bytes, crypto, fs, io, json, net, time, unix |
| **Default union (all six)** | all shipped binaries from one manifest | **42** | **16,655** | **651,954** | 13 modules (union) |

Notes:
- All six entrypoints are present; `pending_entrypoints` is empty.
- The 9 currently unreachable modules are `src/contracts/packet.xsh`, `src/discovery/stun_service.xsh`, `src/dns/resolver.xsh`, `src/dns/server.xsh`, `src/dns/udp.xsh`, `src/dns/zone.xsh`, `src/policy/apply_firewall.xsh`, `src/policy/engine.xsh`, `src/relay/client.xsh`.
  A specialized build must omit them.

### 3.3 Per-module reachable set (lines, bytes, entrypoints)

Entries: `daemon` = `src/node/daemon.xsh`, `agent` = `src/node/agent.xsh`, `node` = `src/node/node.xsh`, `path` = `src/path/agent.xsh`, `controller` = `src/control/controller.xsh`, `relay` = `src/relay/relay.xsh`.

| Module | Lines | Bytes | Reached by |
| --- | ---: | ---: | --- |
| `src/contracts/codec.xsh` | 485 | 20,175 | daemon, agent, controller |
| `src/contracts/control.xsh` | 824 | 40,277 | daemon, agent, node, path, controller, relay |
| `src/contracts/dns.xsh` | 167 | 7,158 | daemon, agent, controller |
| `src/contracts/error.xsh` | 8 | 530 | daemon, agent, node, path, controller, relay |
| `src/contracts/identity.xsh` | 311 | 11,243 | daemon, agent, node, path, controller, relay |
| `src/contracts/node.xsh` | 400 | 19,080 | daemon, agent, node |
| `src/contracts/path.xsh` | 146 | 6,772 | daemon, path |
| `src/contracts/payloads.xsh` | 81 | 3,038 | daemon, agent, controller |
| `src/contracts/policy.xsh` | 192 | 8,207 | daemon, agent, controller |
| `src/contracts/relay.xsh` | 223 | 12,374 | controller, relay |
| `src/contracts/routes.xsh` | 146 | 5,937 | daemon, agent, node, controller |
| `src/contracts/wire.xsh` | 218 | 8,993 | daemon, agent, controller, relay |
| `src/control/client.xsh` | 266 | 9,274 | daemon, agent |
| `src/control/config.xsh` | 252 | 9,600 | controller |
| `src/control/controller.xsh` | 326 | 10,973 | controller |
| `src/control/enroll.xsh` | 456 | 16,398 | controller |
| `src/control/keys.xsh` | 88 | 3,581 | daemon, agent, path, controller |
| `src/control/protocol.xsh` | 867 | 32,164 | daemon, agent, controller |
| `src/control/server.xsh` | 595 | 20,797 | controller |
| `src/discovery/probe.xsh` | 279 | 12,069 | daemon, path |
| `src/discovery/stun.xsh` | 216 | 8,185 | daemon |
| `src/node/agent.xsh` | 134 | 4,803 | agent |
| `src/node/agentlib.xsh` | 1,363 | 53,045 | daemon, agent |
| `src/node/apply.xsh` | 531 | 20,075 | daemon, agent |
| `src/node/daemon.xsh` | 1,286 | 49,574 | daemon |
| `src/node/daemonlib.xsh` | 590 | 19,034 | daemon |
| `src/node/lib.xsh` | 339 | 11,590 | daemon, agent |
| `src/node/node.xsh` | 868 | 29,996 | node |
| `src/path/agent.xsh` | 111 | 3,659 | path |
| `src/path/agentlib.xsh` | 597 | 22,628 | daemon, path |
| `src/path/machine.xsh` | 119 | 4,320 | daemon, path |
| `src/platform/linux/rtnetlink.xsh` | 430 | 15,493 | daemon, agent, node |
| `src/platform/linux/wg.xsh` | 471 | 17,903 | daemon, agent, node |
| `src/policy/firewall.xsh` | 908 | 31,328 | daemon, agent |
| `src/relay/config.xsh` | 261 | 10,355 | relay |
| `src/relay/engine.xsh` | 58 | 3,583 | relay |
| `src/relay/frames.xsh` | 66 | 2,761 | relay |
| `src/relay/queue.xsh` | 79 | 3,234 | relay |
| `src/relay/relay.xsh` | 93 | 3,023 | relay |
| `src/relay/server.xsh` | 621 | 27,121 | relay |
| `src/relay/session.xsh` | 96 | 3,947 | relay |
| `src/store/registry.xsh` | 1,088 | 47,657 | controller |

Unreachable (omitted from specialized binaries):

| Module | Lines | Bytes |
| --- | ---: | ---: |
| `src/contracts/packet.xsh` | 105 | 4,479 |
| `src/discovery/stun_service.xsh` | 64 | 2,127 |
| `src/dns/resolver.xsh` | 308 | 10,403 |
| `src/dns/server.xsh` | 134 | 4,698 |
| `src/dns/udp.xsh` | 250 | 8,645 |
| `src/dns/zone.xsh` | 93 | 3,809 |
| `src/policy/apply_firewall.xsh` | 112 | 3,427 |
| `src/policy/engine.xsh` | 62 | 2,286 |
| `src/relay/client.xsh` | 114 | 4,668 |

## 4. XSH capabilities the compiled binaries need

The manifest lists the top-level XSH modules (with discovered symbols) and
receiver method calls reachable from the default entrypoints. Grouped by
capability:

### 4.1 Standard modules (13)

| Module | Discovered symbols (qualified `module.function`) | Used by modules |
| --- | --- | ---: |
| `bytes` | `bytes.concat`, `bytes.from_ints`, `bytes.from_text`, `bytes.pack_be`, `bytes.pack_le`, `bytes.unpack_be`, `bytes.unpack_le`, `bytes.zero` (plus `Bytes` value methods `hex`, `byte_at`, `len`, `slice`, `base64`, …) | 25 |
| `crypto` | `crypto.ed25519_public`, `crypto.ed25519_sign`, `crypto.ed25519_verify`, `crypto.hmac_sha256`, `crypto.hmac_sha256_verify`, `crypto.x25519_public` | 4 |
| `fs` | `fs.children`, `fs.fsync`, `fs.mknod`, `fs.open_file`, `fs.open_root`, `fs.temp_sibling` | 5 |
| `hash` | `hash.sha256` | 3 |
| `io` | `io.flush_stdout` | 3 |
| `json` | `json.decode`, `json.encode`, `json.read` | 8 |
| `linux` | `linux.genl_family_id`, `linux.getsockname`, `linux.net_constants`, `linux.netlink_open`, `linux.netlink_request`, `linux.netlink_route_request`, `linux.network_dump`, `linux.recvfrom`, `linux.sendto`, `linux.set_socket_timeout`, `linux.setsockopt_int` | 3 |
| `net` | `net.connect`, `net.listen`, `net.udp_bind`, `net.wait_ready` | 8 |
| `process` | `process.command_argv`, `process.kill`, `process.list`, `process.spawn` | 4 |
| `random` | `random.secure_bytes` | 5 |
| `sqlite` | `sqlite.migrate`, `sqlite.open`, `sqlite.rows` | 4 (controller only) |
| `time` | `time.millis`, `time.monotonic`, `time.now`, `time.sleep` | 8 |
| `unix` | `unix.close_fd`, `unix.fd_stat`, `unix.id`, `unix.open_fd`, `unix.read_fd`, `unix.signal_setup`, `unix.take_signals` | 11 |

In the pinned runtime `json`, `process`, `unix`, `sqlite` and `hash` are
standard modules whose implementation source is embedded XSH stdlib
(`src/stdlib.rs`); the others are native runtime modules. `xsht module-graph`
resolves all 13 as `standard`.

### 4.2 Receiver method calls discovered (17)

`accept`, `chmod`, `connect`, `listen`, `metadata`, `mkdir`, `read_text`,
`recv`, `recv_from`, `rename`, `send`, `send_to`, `shutdown`, `tls_accept`,
`tls_connect`, `write`, `write_atomic`.

These matter because XSH hides whole capability families behind methods rather
than module functions: TLS is reached only through `TcpConnection.tls_accept`
(server, controller/relay) and `TcpConnection.tls_connect` (client, node
agent); `Path` methods perform filesystem operations in modules that never
`use fs`.

### 4.3 Capability requirements by area

| Area | Required by xnet | Notes |
| --- | --- | --- |
| TCP sockets | `net.listen`, `net.connect`, `TcpListener.accept`, `TcpConnection.send`/`recv`/`close`/`shutdown`, timeouts via `time.millis` | controller/relay servers, node agent control client |
| UDP sockets | `net.udp_bind`, `UdpSocket.send_to`/`recv_from`, `net.wait_ready` | path agent probes, discovery, relay client, adapter-facing sockets |
| TLS | `tls_accept(cert_chain, key, timeout)`, `tls_connect(server_name, ca_certificate, timeout)` | TLS 1.2/1.3 via rustls-graviola; xnet pins CA PEM bytes with `ca_sha256` (`hash.sha256`) and `server_name`; no system trust store; no client certificates (XSH-722 pending) — device auth is an in-session Ed25519 challenge (`crypto.ed25519_verify`) |
| Crypto | `crypto.ed25519_public`/`sign`/`verify`, `crypto.x25519_public`, `crypto.hmac_sha256`/`hmac_sha256_verify`, `random.secure_bytes` | `x25519_shared`, `chacha20poly1305_seal/open`, `xchacha20poly1305_seal/open` shipped in `34d13701` and qualified, but **not called** by reachable xnet today; they are the primitives for a future userspace WireGuard adapter |
| Filesystem/state | `fs.children`, `fs.open_root`, `fs.temp_sibling`, `fs.mknod`, `fs.open_file`, `fs.fsync`; Path `chmod`, `metadata`, `mkdir`, `read_text`, `write_atomic`, `rename`; `unix.fd_stat`/`open_fd`/`read_fd`/`close_fd`; `unix.id` | node agent state, peer map, adapter state/path files, controller config/DB paths, relay config, atomic 0600 writes, 0700 dirs |
| SQLite | `sqlite.open`, `sqlite.migrate`, `sqlite.rows` | controller registry (`src/store/registry.xsh`, 1,088 lines); not needed by node daemon or relay |
| Process supervision | `process.command_argv`, `process.spawn`, `process.kill`, `process.list` | node agent/node spawn and supervise one `xnet-adapter` per peer and detect reused PIDs; `process.list()` exposes space-joined argv and xnet relies on exact token equality |
| Crypto RNG/timers | `random.secure_bytes`; `time.now`, `time.monotonic`, `time.millis`, `time.sleep`; deadlines in `recv_from`/`accept`/`tls_*` | leases, rotations, timeouts, probe scheduling, backoff |
| Linux netlink/WireGuard | `linux.genl_family_id`, `linux.netlink_open`, `linux.netlink_request`, `linux.netlink_route_request`, `linux.network_dump`, `linux.net_constants`, `linux.getsockname`, `linux.setsockopt_int`, `linux.set_socket_timeout`, `linux.sendto`, `linux.recvfrom` | kernel WireGuard generic netlink, addresses/routes, nftables via `NETLINK_NETFILTER` (`src/policy/firewall.xsh`); raw `unix.*_fd` + `linux.sendto/recvfrom` for ancillary data |
| Signals/IO | `unix.signal_setup`, `unix.take_signals`, `io.flush_stdout`, stdout/stderr buffering, exit codes | graceful stop files/signals, ready files, CLI output |
| JSON/config | `json.decode`, `json.encode`, `json.read` | configs, peer maps, state, agent/controller responses |
| Regex (implicit) | `rx"..."` literals | reachable modules `contracts/{dns,identity,node}`, `control/config`, `node/apply` use `rx` literals; the binary needs the regex engine even without `use regex` |
| Language/runtime semantics | records, ordered maps, lists, UTF-8 `Str` and `Bytes` methods (`hex`, `base64_decode`, `pack_*`, `unpack_*`, `slice`, `find`, …), `Result`/error families, `defer` cleanup, checked arithmetic, deadlines/signals, `sort-by`, formatting, file-relative error text | all reachable modules |

Capabilities by binary:
- **Node daemon (`src/node/daemon.xsh`, 26 modules, 11,328 lines, 441,673 B)**: all of
  the above except `sqlite`, `tls_accept`, and `accept`/`listen`/`shutdown`/
  `write` (`write` appears only in `src/control/server.xsh`); it needs
  `tls_connect`, `process.*` for adapter supervision,
  `linux.*` netlink for kernel WireGuard/routes/nftables, `fs`/`unix` state,
  crypto Ed25519/X25519/HMAC, random, time, json, regex, net UDP/TCP.
  (`src/node/agent.xsh` + `src/node/node.xsh` + `src/path/agent.xsh` = 25
  modules, 10,132 lines, 394,408 B source.)
- **Controller**: adds `sqlite.*`, `tls_accept`, `accept`, `listen`, and
  controller-side `net.*`; no `process.spawn` supervision of adapters.
- **Relay**: `tls_accept`, `accept`, `listen`, `recv`/`send`/`shutdown`, time,
  io, unix, fs/json config, contracts crypto verify.
- **XSH-719 (`linux.tun_open`)**: not required by the current Linux daemon or
  adapter — kernel WireGuard owns the interface via netlink, and
  `native/adapter/adapter.c` does not open TUN. It matters only if xnet adds a
  rootless/macOS utun path or a daemon-owned userspace TUN. **XSH-722 (TLS
  client certs)** is optional (removes the in-session challenge). **XSH-723
  (IPv6 helper)** is optional; xnet already configures IPv6 through raw
  rtnetlink payloads.

## 5. Specialization contract xnet asks of XSH

### 5.1 Inputs and outputs

- **Input**: the committed manifest `dev/n6/native-compile/closure.json` (or
  the same entrypoint list, resolved by the XSH compiler) plus the xnet source
  tree at the pinned commit. The manifest is the contract: entrypoints,
  reachable xnet modules, transitive XSH standard modules/capabilities, and
  discovered method calls.
- **Outputs** (one static executable per target per binary):
  - `xnet-node` (daemon; currently the three node/path entrypoints until
    `src/node/daemon.xsh` lands),
  - `xnet-controller`,
  - `xnet-relay`.
  - xnet does not ask for one binary containing the controller/relay/client
    union; per-binary closures are subsets of the union manifest.
- **Targets**: `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`
  (static musl single binaries; the 2 MiB gate is stated for the standalone
  Linux client and is measured on both), optionally
  `aarch64-apple-darwin` as a reference (macOS has no kernel WireGuard; the
  reference target is not the gate).
- **Closure**: emit/link only reachable xnet modules and the XSH standard
  modules, embedded stdlib sources and runtime services they transitively use
  (section 4), plus no unreachable xnet module (10 currently). The compiler
  must reject or flag drift (a module or XSH capability used outside the
  manifest) until the manifest is regenerated and reviewed.

### 5.2 Dynamic inputs and determinism

- **No dynamic code or runtime dependencies on Linux**: one static executable
  per binary, no shared libraries (in particular no OpenSSL, no dynamic libc,
  no shared SQLite), no dynamic module loading, no reading `.xsh` sources or
  prepared-cache files, no interpreter/prepared image verification at run time
  when code is fully compiled. XSH must state what remains if it retains an
  interpreter for refused functions; a retained interpreter/runtime that keeps
  the binary over 2 MiB or idle memory over 5 MiB does not satisfy the gate.
- **Dynamic inputs that remain** are deployment data only: config JSON, state
  directory files (mode 0700/0600), SQLite registry DB for the controller,
  TLS cert/key files, and adapter path/grant files. xnet does not use the
  system CA store; the CA PEM path and SHA-256 pin (`ca_sha256`) are explicit
  config fields. For a self-contained Linux client the compiler should support
  embedding configured TLS root/CA pins (or compiling the CA bytes into the
  binary from build inputs) so no CA file lookup is required unless the
  deployment config overrides it; device seeds/private keys stay in config or
  state files and are never compiled in or passed in argv.
- **Determinism**: the manifest is byte-deterministic and enforced by
  `closure.xsh --check` plus `tests/bootstrap/native_closure.xsh` in the
  ordinary `xsht test` suite. The compiled artifact should be reproducible for the
  same (xnet commit, XSH revision, toolchain, target, manifest digest): no
  build paths, timestamps or nondeterministic iteration in the binary; report
  artifact SHA-256, byte size, target, XSH commit, xnet manifest SHA-256 and
  toolchain identity, plus a size breakdown by component and a report of any
  function left interpreted/refused. xnet's verification compares repeated
  builds (same input → same digest) and records the result.

### 5.3 How xnet verifies the artifact

1. **Closure match**: `closure.xsh --check` passes; the compiler's emitted
   reachable module/capability report equals the manifest (or a documented
   per-binary subset); unreachable modules are absent (e.g. `strings`/symbol
   checks and size report).
2. **Artifact shape**: `file`/`ldd` show a static executable with no dynamic
   dependencies; digest/size recorded; build repeated for reproducibility;
   manifest digest embedded/reported.
3. **Behavioral parity**: xnet's existing namespace harnesses
   (`tests/netns/n2.sh`, `tests/netns/n3.sh`, `dev/n3/netns`,
   `dev/n5/soak`) run with the compiled binary substituted for `xsh src/...`
   (same assertions, same zero-plaintext check); daemon soak
   (`N6-F-UNIT-004`) once the daemon exists; CLI error/exit behavior matches
   the interpreted reference on representative cases; `xsht test` stays green
   for the interpreted source reference.
4. **Size gate**: total shipped standalone Linux client bytes (compiled binary
   + adapter if separate + any required assets/libs) ≤ 2,097,152 B.
5. **Idle memory gate**: compiled daemon idle private memory ≤ 5,242,880 B
   (PSS / Private_Clean+Private_Dirty on Linux; RSS on macOS reference).
6. **Throughput gate**: compiled client direct path ≥95% of kernel WireGuard
   direct throughput under matched conditions, including the unpaced/line-rate
   measurement added below.
7. **Receipts and review**: committed receipts under
   `dev/n6/native-compile/receipts/`; independent review of the compiled
   artifact/build chain and behavior (new trust boundary: generated code,
   stripped runtime, no dynamic deps, secret handling unchanged); then the
   coordinator updates `conformance/cases.json` and `docs/acceptance.md`.

## 6. Gates (same numbers as `N5-E-BENCH-002`; not relaxed)

| Gate | Target | Current interpreted baseline |
| --- | ---: | --- |
| Standalone Linux client size | **≤ 2 MiB (2,097,152 B)**, including required runtime and all shipped pieces (binary + adapter if separate) | 52,277,612 B x86_64 (24.93×); 45,041,428 B arm64 (21.48×); adapter alone 20,398,240 B |
| Idle private memory of running compiled daemon | **≤ 5 MiB (5,242,880 B)** PSS/RSS after steady state, no traffic | XSH idle loop 21,688,320 B; relay 28,659,712 B; controller 34,021,376 B; adapter 2,015,232 B PASS; no unified daemon yet |
| Direct throughput vs kernel WireGuard | **≥ 95%** of kernel WireGuard direct, matched conditions (MTU 1420, same payload/host), **including unpaced/line-rate** measurement | PASS in paced lab condition (101.06%/100.24%, ~170 Mbps offered); unpaced/line-rate unmeasured |

Size-gate implication for the adapter: because the static C adapter with
static OpenSSL is 20.4 MB, the 2 MiB gate cannot pass with a separate
OpenSSL-linked adapter. Meeting the gate requires the adapter path to be
folded into the compiled XSH binary (XSH already has TLS/crypto/UDP primitives)
or built as a separate specialized binary without static OpenSSL — and XSH
native compilation must shrink the ~31 MB runtime itself well below 2 MiB.
xnet does not relax these numbers; `N5-E-BENCH-002` and `N6-B-UNIT-002` stay
unmet until receipts show all three gates.

## 7. Measurement method and receipt format

Receipts live in `dev/n6/native-compile/receipts/`; the format and required
fields are defined in `dev/n6/native-compile/receipts/README.md`. Existing N5
drivers are the starting point and are reused where applicable:

- **Size** (method from `dev/n5/closure/closure-size.sh` /
  `inside-size-*.sh`): build the compiled binaries from the committed manifest
  on the target, record `sha256`, byte size, `file`, `ldd`/static check, build
  twice for digest equality, sum all shipped pieces, compare with 2,097,152 B
  (`gap_bytes`, `ratio_to_target`, PASS/FAIL). Record manifest SHA-256, XSH
  commit/release and xnet commit; list any assets, dylibs or data files shipped
  with the binary.
- **Idle memory** (method from `dev/n5/closure/idle-memory.sh` /
  `inside-memory-*.sh`): run the compiled daemon under a fresh state/config in
  an isolated Linux netns/container (`--network none`, loopback only, no
  traffic), wait for steady state (≥1 s), sample `/proc/<pid>/smaps_rollup`
  (`Pss`, `Private_Clean`, `Private_Dirty`) and `/proc/<pid>/status`
  (`VmRSS`, `VmHWM`) at 1 s intervals over a 5 s window; record kernel/OS,
  loadavg for context, command, config, PSS timeline and median/last; compare
  with 5,242,880 B. Kernel WireGuard kernel memory is recorded as not measured
  (separate).
- **Direct throughput** (extend `dev/n5/closure/direct-throughput.sh` /
  `inside-direct-throughput.sh`): same nested namespaces and veth/bridge, MTU
  1420 matched on veth and both `wg0`, inner `100.64.0.1/.2`, same host and
  image, baseline kernel WireGuard alone vs xnet compiled client direct path
  (controller enrollment + `agent sync`/daemon, kernel `wg0`, adapter direct;
  relay disabled). Keep the existing paced 1200 B×2000 and 1200 B×20000
  repeated runs, and add an **unpaced/line-rate** measurement: drive the blast
  without the 1 ms/20-packet pacing sleep (add an explicit no-pacing mode or
  driver) at a payload/count large enough to fill the path, recording offered
  and sink goodput, packet counts/loss, elapsed, RTT p50/p95, load/uncontended
  evidence; require ≥95% of the baseline for both paced and unpaced runs.
  Record host/image/kernel, exact commands, digests, and caveats (same-host
  virtual link vs physical NIC).
- **Functional**: netns n2/n3 and daemon soak receipts naming the compiled
  binary digests and showing the same PASS lines and zero-plaintext checks as
  the interpreted runs.

Acceptance checklist for `N6-B-UNIT-002`:

- [ ] `closure.xsh --check` green in the tree used to build (manifest matches
      committed `closure.json`; all six entrypoints including the daemon present).
- [ ] XSH release/pin provides the compiler + specialization; XSH commit,
      toolchain, and build command recorded.
- [ ] `xnet-node` (daemon), `xnet-controller`, `xnet-relay` compiled from the
      manifest entrypoints for Linux x86_64 and aarch64 musl (macOS reference
      optional); unreachable modules absent; compiler closure report matches
      manifest; no dynamic dependencies on Linux; reproducible digest recorded.
- [ ] Size receipt: total shipped standalone Linux client ≤ 2,097,152 B per
      target, all pieces counted (including adapter approach).
- [ ] Functional receipts: namespace n2/n3 + daemon soak with compiled
      binaries PASS with zero plaintext; behavior/exit diagnostics match.
- [ ] Idle-memory receipt: compiled daemon PSS (`Private_*`) ≤ 5,242,880 B.
- [ ] Direct-throughput receipt: ≥95% of kernel WireGuard direct paced **and**
      unpaced/line-rate, matched conditions.
- [ ] Independent review of the compiled artifact/build chain and behavior;
      receipts committed; coordinator updates cases/acceptance (`N6-B-UNIT-002`
      → passing only when all gates pass).
- [ ] Interpreted XSH runtime remains test/tooling/dev path only; no regression
      in `xsht check .`/`xsht test` and the dev harnesses.

## 8. xnet vs XSH responsibilities and the first milestone

| xnet delivers | XSH delivers |
| --- | --- |
| Committed reachable-closure manifest + `--check` generator (`dev/n6/native-compile/closure.xsh`, `closure.json`) | Compiler/specialization pipeline consuming the entrypoints/manifest |
| Per-binary entrypoints and closure sets, capabilities spec (this document) | Whole-program native compilation of effectful reachable code and entrypoints |
| Verification harness: substituted compiled binaries in netns/soak, size/memory/throughput drivers adapted from N5, receipt format, independent review request | Runtime/stdlib/tooling pruning by reachable closure; static single binary per target; TLS/crypto without OpenSSL; deterministic reproducible build |
| Gate evaluation and evidence receipts; no relaxation of 2 MiB / 5 MiB / 95% | Closure/size report, interpreted-function report, implementation of XSH-719/722/723 as needed (none block the Linux client except optional mTLS/IPv6 helpers) |
| No XSH edits; asks relayed through the CoS | No xnet edits; coordinates through the CoS |

**First milestone (M0) — size measurement:** a compiled
hello/daemon binary of the reachable closure to measure size. XSH
builds a static `x86_64-unknown-linux-musl` executable from the committed
manifest entry set (default union: 42 modules, 16,655 lines, 651,954 B source;
node daemon entry: 26 modules, 11,328 lines, 441,673 B) that at least
loads/runs a minimal daemon entry (for example `xnet-node --help`
or a daemon status/idle entry), reports its byte size against the 31,262,568 B
generic runtime and the 2,097,152 B gate, its size breakdown (runtime/stdlib/
compiled code/data), and the list of reachable functions left interpreted or
refused by the translator. This is a measurement-only receipt
(`qualification_claim=false`); current `cargo dev native` can already produce
a ~runtime-sized static binary with pure functions compilable, so M0 measures
how far closure pruning and effectful compilation move the size. M1 = fully
compiled daemon + controller + relay with functional parity and
size gate; M2 = idle-memory gate; M3 = paced and unpaced throughput gate.

## XSH asks to relay

Concrete asks for the XSH captain, with references to what exists today:

1. **Whole-program effectful native compilation.** Translate entrypoints,
   module bodies, effects (`net`/`fs`/`sqlite`/`process`/`linux`/`tls_*`/
   `unix.*`), recursion, errors/`Result`, `defer` and deadlines/signals, not
   only pure functions (`experiments/native-lex/translate.rs` currently
   refuses effects and recursion; `docs/roadmap.md` lines 2026-2085).
2. **Closure-driven specialization and runtime trimming.** Use the committed
   manifest (`dev/n6/native-compile/closure.json`) or entrypoints to include
   only reachable xnet modules + their transitive XSH standard modules
   (`json`, `process`, `unix`, `sqlite`, `hash` embedded sources in
   `src/stdlib.rs`; native modules in `src/modules/mod.rs`) and omit tooling
   (`xsht`/checker/verifier/profile/trace/api/codec/archive/tui/ssh/tools),
   unused stdlib and the ~31 MB generic runtime surface. Roadmap sequence step
   6 ("standalone binaries and runtime trimming", `docs/roadmap.md:2189`).
3. **Compiler interface + reports.** A command taking entrypoints/manifest,
   emitting one static binary per target per binary, reporting reachable
   modules/capabilities vs the manifest (fail on drift), per-component size
   breakdown, and functions left interpreted/refused (the roadmap's
   `xsht compile --explain` idea, `docs/roadmap.md:2212`). Deterministic,
   reproducible output embedding/reporting XSH commit, xnet manifest SHA-256,
   target and toolchain identity.
4. **Static single binaries per target.** `x86_64-linux-musl` and
   `aarch64-linux-musl` (static, no OpenSSL/shared libs, no runtime module
   loading or prepared-cache/source reads), optionally `aarch64-apple-darwin`
   reference. TLS via embedded rustls-graviola; CA pins embeddable/compiled
   (xnet config carries `ca_file` + `ca_sha256`, no system trust store).
5. **Memory and performance.** Compiled daemon idle private memory ≤ 5 MiB
   (drop interpreter/image verification for fully compiled paths); compiled
   direct path ≥ 95% of kernel WireGuard direct including unpaced/line-rate
   (~170 Mbps paced lab baseline passes today only with the interpreted
   runtime + separate C adapter).
6. **Capability coverage.** All 13 standard modules and 17 receiver method
   calls in section 4 with xnet-relevant semantics preserved (`process.list`
   space-joined argv contract, fd/signal/buffered-IO, TLS `tls_accept`/
   `tls_connect` CA pin and timeouts, SQLite for controller, JSON key order,
   regex literals, checked arithmetic/errors). Already shipped in `34d13701`:
   `crypto.ed25519_public/sign/verify`, `crypto.x25519_public/shared`,
   `chacha20poly1305`/`xchacha20poly1305`, `random.secure_bytes`,
   `linux.netlink_*`/`genl_family_id`/`sendto`/`recvfrom`,
   `tls_accept`/`tls_connect` without client certs. Open tickets affecting
   xnet: `XSH-719` (TUN; only future/rootless/macOS TUN — current Linux daemon
   and adapter use kernel WireGuard netlink and no TUN), `XSH-722` (TLS client
   certs; optional, replaces the in-session Ed25519 challenge), `XSH-723`
   (IPv6 helper; optional, xnet uses raw rtnetlink).
7. **Adapter path (20.4 MB static C with OpenSSL).** XSH should report whether
   the adapter's UDP/TLS datapath can be compiled from XSH (using
   `net.udp_bind`/`send_to`/`recv_from`, `tls_connect`, timers, `process`
   supervision or in-process loop) and meet the throughput/memory/size gates;
   the earlier XSH relay prototype cost ~5× the C relay CPU per MiB
   (`docs/backend-decision.md`), so a measured compiled-XSH adapter comparison
   is required. Until measured, the adapter stays a separate reviewed native
   piece; note its static OpenSSL link alone is 20.4 MB, so the 2 MiB client
   gate requires either folding the adapter into the compiled XSH daemon (no
   OpenSSL) or a separate adapter that fits the budget. Linux daemon does not
   need TUN; macOS userspace WireGuard/utun remains the XSH-719/separate-native
   path.
8. **Close the contract — first milestone M0.** Produce the compiled
   daemon size-measurement binary from the current manifest and
   report size/breakdown/coverage (section 8) so xnet can verify manifest
   matching and record the first `compile-<target>.txt` receipt.
