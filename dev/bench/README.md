# xnet benchmark driver

`dev/bench/run.xsh` is the minimal benchmark driver skeleton for N0. It records
the host environment, the workload parameters and per-sample timing in a
documented receipt. It does not fabricate numbers and its self-test is not a
product performance claim.

## Usage

```sh
path=$(sh dev/acquire)
export PATH="$path:$PATH"
xsh dev/bench/run.xsh --list-scenarios
xsh dev/bench/run.xsh --scenario loopback-udp \
  --payload-bytes 64 --mtu 1280 --concurrency 1 --samples 64 \
  --out dev/bench/receipts/selftest-loopback-udp.json
xsh dev/bench/run.xsh --scenario loopback-udp --format text
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--scenario NAME` | `loopback-udp` | Scenario name |
| `--payload-bytes N` | `64` | Datagram payload size, 1..65507 and <= MTU |
| `--mtu N` | `1280` | Modeled MTU recorded in the workload |
| `--concurrency N` | `1` | Datagrams sent per sample batch |
| `--samples N` | `32` | Sample batches recorded |
| `--contention TEXT` | automatic | Operator note overriding the automatic contention note |
| `--format json\|text` | `json` | Receipt format |
| `--out PATH` | stdout | Receipt path; `-` means stdout |
| `--list-scenarios` | | Print available scenario names |
| `--help` | | Print usage |

Exit status is 0 only when `status` is `ok`; a usage error exits 2 and a failed
sample batch exits 1 after writing the receipt.

## Scenarios and extension point

`loopback-udp` is the only built-in scenario and is the driver self-test: it
binds two loopback UDP sockets, sends `concurrency` zero-filled datagrams of
`payload_bytes` per sample, echoes each datagram back from the server socket
and records the round-trip elapsed time. It proves the driver can record an
environment, a workload and real measured samples without touching external
networks.

Lane B and N3 add product scenarios in the same file:

1. Add a `run_<name>` proc next to `run_loopback_udp` that measures the target
   dataplane (for example WireGuard direct or forced relay) and returns
   `Measurements`.
2. Add the name to `scenario_names()` and dispatch it in `run_scenario`.
3. Run on the target host with the same workload flags and save the receipt
   under `dev/bench/receipts/<lane>-<scenario>.json`.
4. Reference that receipt path from the matching case in `conformance/cases.json`.

The driver records what it measures; it does not decide qualification. Only
the frozen matrix with committed evidence can mark a qualification case
`passing`.

## Receipt schema `xnet-bench-receipt-v1`

JSON receipts are one object with these fields (keys sorted by `json.encode`):

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `xnet-bench-receipt-v1` |
| `kind` | string | `selftest` for `loopback-udp`, `benchmark` for product scenarios |
| `qualification_claim` | bool | Always `false`; receipts are measurements, never qualification |
| `status` | string | `ok` when `completed == samples` and `failed == 0`, else `failed` |
| `scenario` | string | Scenario name |
| `environment` | object | Host and contention record, below |
| `workload` | object | Workload record, below |
| `measurements` | object | Measured samples, below |

`environment`:

| Field | Meaning |
| --- | --- |
| `hostname`, `sysname`, `machine` | Host identity |
| `kernel_release`, `kernel_version` | `uname` kernel identity |
| `os_name`, `os_version` | `/etc/os-release` or platform release, `unknown` if unavailable |
| `cpu_count` | CPUs available to the process |
| `load1`, `load5`, `load15` | Load averages at receipt start |
| `contended` | `load1 > cpu_count` |
| `contention_note` | Operator note or automatic note explaining contention state |
| `xsh_version` | `xsh -V` output |

`workload`:

| Field | Meaning |
| --- | --- |
| `scenario` | Scenario name |
| `payload_bytes` | Payload size in bytes |
| `mtu` | Modeled MTU in bytes |
| `concurrency` | Datagrams per sample batch |
| `samples` | Sample batches requested |

`measurements`:

| Field | Meaning |
| --- | --- |
| `completed` | Sample batches that completed and verified |
| `failed` | Sample batches that failed |
| `sample_ns` | Sorted elapsed nanoseconds per completed batch |
| `total_elapsed_ns` | Sum of `sample_ns` |
| `min_ns`, `max_ns` | Smallest and largest `sample_ns` (0 when no samples) |
| `median_ns` | `sample_ns[len / 2]` |
| `p95_ns` | `sample_ns[min(len * 95 / 100, len - 1)]` |

For `loopback-udp`, one sample is one batch of `concurrency` echo round trips;
`sample_ns` includes sending, server echo and receiving all datagrams in the
batch. Timing uses `time.monotonic()`; encountered load is kept in the receipt
so a contended host run is visibly marked (`contended: true`) and cannot be
mistaken for qualification-grade data. A qualification host must be
uncontended and the note should say so.

Text receipts (`--format text`) print the same fields as `key=value` lines,
one record per line; `sample_ns` is available in the JSON receipt.

## N5-E-BENCH-001 driver and matched-MTU rerun

`dev/n5/bench/run.sh` is the N5-E-BENCH-001 uncontended performance driver. It
runs from sentry (macOS arm64), snapshots host load before and after
measurement, refuses to start unless load1 is at most 1.0 per 4 CPUs on every
measured host (`load1 <= cpus / 4.0`; `--allow-contended` proceeds with a
recorded caveat), and writes:

- `dev/bench/receipts/n5-native-performance.{json,md}`: summary with host load
  values, per-target `loopback-udp` driver self-test receipts (`kind=selftest`,
  `qualification_claim=false`) for sentry macOS arm64, local ctrs Alpine
  aarch64 and threadripper Alpine x86_64, the matched-MTU DERP/Tailscale
  comparison and the same-session xnet relay RTT/goodput lines.
- `dev/bench/receipts/n3-derp-tailscale-mtu-matched.{md,json}`: the
  `tests/netns/tailscale_bench_host.sh` rerun with `XNET_REMEASURE_XNET=1`,
  `XNET_TSNET_MTU=1420` (matched to xnet kernel WireGuard MTU) and exploratory
  narrow/paced tsnet blasts; the receipt records the observed tsnet MTU and
  never claims parity (`qualification_claim=false`).
- `dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt`:
  the exploratory loopback TLS relay queue/backpressure probe output.

`dev/bench/run.xsh --scenario loopback-udp` remains a driver self-test; it is
not a product performance claim. See `dev/n5/bench/README.md` for the quiet
window commands, expected runtime and smoke instructions.

## N6-E-BENCH-001 Iroh comparison

`dev/n6/iroh-bench/` holds a dev-only Rust crate (`iroh =1.4.1`, `Cargo.lock`
committed) and XSH drivers that measure Iroh application workloads with
`RelayMode::Disabled` and no address lookup: 64 B x 500 QUIC stream echo RTT,
1200 B x 2000 stream blast, 1 MiB stream echo, and connection setup latency.
The comparison receipt is `dev/bench/receipts/n6-iroh-comparison.{json,md}`
with raw Iroh rows in `dev/n6/iroh-bench/receipts/n6-iroh-measured.json`,
same-window xnet reruns in
`dev/n6/iroh-bench/receipts/n6-xnet-{direct-throughput-c-same-window.txt,n3-bench-c-same-window.md}`
and xnet reference numbers from `dev/n6/adapter/receipts/`,
`dev/bench/receipts/n6-adapter-xsh-mtu-matched.md` and
`dev/n6/sdk/receipts/n6-sdk.txt`. It is a workload comparison (compiled Rust
QUIC vs kernel WireGuard + adapter + interpreted XSH `net_bench`),
`qualification_claim=false`, and not a dataplane capacity or parity claim; see
the receipt for comparability notes and caveats. No new `run.xsh` scenario is
added.

## Committed self-test receipt

`dev/bench/receipts/selftest-loopback-udp.json` is one real run of the
`loopback-udp` self-test on the development host. It is a driver sanity record
only. It is not a benchmark of xnet, WireGuard, Tailscale, a relay or any
network path, and the matrix marks it as a self-test.
