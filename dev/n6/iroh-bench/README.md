# Iroh workload benchmark (`N6-E-BENCH-001`)

Dev-only Rust crate and container driver that measure Iroh application
workloads for an honest comparison with xnet's lab receipts. It is a
measurement tool, not a product component: it is not part of the shipped
closure, and every receipt carries `qualification_claim=false`. Nothing here
requires xnet to use QUIC; the comparison is of equivalent workloads, with the
stack differences recorded in
[`dev/bench/receipts/n6-iroh-comparison.md`](../../bench/receipts/n6-iroh-comparison.md).

## Crate and build

`Cargo.toml` pins `iroh = "=1.4.1"` from crates.io with
`default-features = false, features = ["tls-ring"]` (no `metrics`,
`portmapper` or `fast-apple-datapath` features). `Cargo.lock` is committed
(sha256 `b5ce05bbb6933295476358cdb2181c883640f8c26d29969f30277b983c421c91`).
The lock resolved `iroh 1.4.1`, `noq 1.7.0`, `iroh-base 1.7.0`,
`iroh-relay 1.7.0`, `rustls 0.23.49`, `tokio 1.55.1` and `libc 0.2`.
`iroh 1.4.1` requires rustc >= 1.91.

The binary runs with `RelayMode::Disabled`, no address-lookup services and
direct IP transport only (`Endpoint::builder(presets::Minimal)
.clear_ip_transports().bind_addr(...)`), so connections use the supplied
direct address and no public relay or DNS infrastructure is contacted. The
container runs with `--network none`.

Build on Linux (`threadripper`, Alpine x86_64, pinned stable Rust 1.99.1,
musl host target; artifacts stay under `.work/tmp`):

```sh
# local worktree root: stage the crate to the Linux host
tar --no-xattrs -cf - -C dev/n6/iroh-bench Cargo.toml Cargo.lock src |
  ssh threadripper 'rm -rf /home/josh/repos/laputa-systems/xnet/.work/tmp/iroh-bench &&
    mkdir -p /home/josh/repos/laputa-systems/xnet/.work/tmp/iroh-bench &&
    tar xf - -C /home/josh/repos/laputa-systems/xnet/.work/tmp/iroh-bench'
ssh threadripper 'export PATH=/home/josh/.cargo/bin:$PATH
  cd /home/josh/repos/laputa-systems/xnet/.work/tmp/iroh-bench
  CARGO_TARGET_DIR=/home/josh/repos/laputa-systems/xnet/.work/tmp/iroh-bench-target \
    rustup run stable cargo build --release'
```

The receipt records the binary sha256 and the `rustc`/`cargo` versions.

## Workloads

| Mode | Workload | xnet side workload |
| --- | --- | --- |
| `rtt` (`rtt64x500`) | 64-byte request/response echo over one bidirectional QUIC stream, 500 samples at 1 ms spacing | `net_bench` 64B UDP echo, 500 samples at 1 ms spacing (`n3-bench`, direct throughput) |
| `blast` (`blast1200x2000`) | one-way 1200 B x 2000 frames (2,400,000 B) over one QUIC stream, sink acknowledges received byte count | `net_bench` sink/blast 1200B x 2000 (`n3-bench`, direct throughput) |
| `echo1m` | 1 MiB write + echo over one bidirectional QUIC stream (verified) | rootless SDK named-service stream 1 MiB echo (functional receipt; no committed timing) |
| `setup` | 20 fresh connection establishments (`endpoint.connect`) after endpoint bind | no committed xnet setup-latency number (kernel WireGuard handshake timestamps are 1 s resolution) |

`blast` measures offered time (client write loop + `finish`) and sink-delivery
time (first write to sink acknowledgement); `rtt` measures each request/round
trip with the stream kept open. Client CPU is read with
`getrusage(RUSAGE_SELF)` around connect + workload; server CPU is read with
`getrusage` inside each stream handler and the driver also samples
`/proc/<pid>/stat` around the server process.

## Running

Host-side driver (stages the worktree, verifies the pinned `xsh` sha256, runs
the in-container driver with the prebuilt binary mounted at `/bin/iroh-bench`
and copies the receipt to `dev/n6/iroh-bench/receipts/n6-iroh-measured.json`):

```sh
xsh dev/n6/iroh-bench/run-host.xsh --host threadripper [--allow-dirty]
```

The container driver `dev/n6/iroh-bench/run.xsh` creates hub namespace `hub`
with bridge `br0` and namespaces `a` (10.99.1.1/24) and `b` (10.99.1.2/24)
over veth pairs at MTU 1420 — the topology shape used by the xnet `n3-bench`
and direct-throughput receipts — starts a fresh server endpoint in `b` for
each repeat, and runs the client in `a`. Defaults: 5 repeats per workload,
plus one unrecorded warmup connection. Env knobs: `XNET_IROH_BIN`,
`XNET_RECEIPT_DIR`, `XNET_IROH_RECEIPT`, `XNET_IROH_REPEATS`,
`XNET_IROH_RTT_PAYLOAD`, `XNET_IROH_RTT_COUNT`, `XNET_IROH_RTT_INTERVAL_US`,
`XNET_IROH_BLAST_PAYLOAD`, `XNET_IROH_BLAST_COUNT`, `XNET_IROH_ECHO_BYTES`,
`XNET_IROH_SETUP_CONNECTIONS`, `XNET_IROH_WORK`.

Measurement windows are run on a quiet `threadripper` (32 CPUs; record
`load1/load5/load15` before and after; the comparison receipt records the
observed load).

## Receipts

- `receipts/n6-iroh-measured.json` — raw in-container measurement, schema
  `xnet-iroh-bench-v1` (environment, tool versions/digests, per-workload rows
  including the raw client/server lines).
- `dev/bench/receipts/n6-iroh-comparison.{json,md}` — comparison receipt with
  the Iroh numbers, xnet reference numbers and sources, comparability notes
  and caveats.
