# N3 relay benchmark receipt (prepared, not run)

schema: xnet-bench-receipt-v1
kind: benchmark
qualification_claim: false
status: unverified (harness prepared; N2/N3 run request pending)
scenario: xnet-relay-udp-echo / xnet-relay-goodput

## Environment and workload

Not measured yet. `tests/netns/n3.sh n3-bench` measures an isolated namespace
topology (namespaces `a`, `b`, `svc` over a veth bridge, kernel WireGuard MTU
1420, controller TLS 8443 and TLS relay 443 in `svc`, xnet relay path forced by
agent configuration with no direct underlay peer) using the pinned Alpine
container and pinned XSH from `tests/netns/Dockerfile`. The planned workload
matches the N0 RTT workload for the RTT half (inner 64-byte UDP echo, 500
samples, 1 ms spacing) and measures a one-way inner UDP 1200-byte blast for
goodput; the N0 throughput baseline used iperf3 TCP `-P 4`, so throughput is
recorded as reference only under an explicitly different workload.

## Measured results

Not run. No numbers are recorded in this prepared receipt; they are produced
only by a committed `tests/netns/n3.sh n3-bench` run and copied here by
`tests/netns/run-n3.sh` (alongside `n3-bench.json`, schema-shaped, and
`n3-loopback-selftest.json`).

## N0 baseline references (retained, not remeasured here)

- `dev/spike/receipts/adapter-relay-rtt.txt` (kernel WG + adapter + C TLS
  relay, RTT via netmeasure echo, 500 samples, 64-byte payload, 1 ms spacing)
- `dev/spike/receipts/adapter-relay-tcp-1.json` (iperf3 TCP `-P 4 -t 4`)
- Conditions and caveats: `docs/backend-decision.md` (same Linux host family,
  higher container load average during N0 runs; N0 used a dev C TLS relay and
  iperf3 TCP goodput, while this harness measures the xnet XSH relay and UDP
  echo/blast).

## DERP and Tailscale comparison

Status: **unverified**. Exact blocker: the pinned `--network none` Alpine
qualification container has no pinned offline DERP or Tailscale binary,
service, or network environment (`sources.lock.json` pins reference revisions
only; no offline executable was staged). No DERP/Tailscale numbers are
estimated or invented. When a pinned offline comparison binary/environment
exists, the same namespaces, MTU, payload, concurrency, path and impairment
must be measured in the same run.

## Exact run command after the N2/N3 run request

```sh
sh tests/netns/run-n3.sh n3-bench
```

Then commit the copied `dev/bench/receipts/n3-bench.md` and
`dev/bench/receipts/n3-bench.json` with the measured environment, raw samples
and comparison notes.
