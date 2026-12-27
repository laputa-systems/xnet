# N3 relay benchmark receipt (N3-E-BENCH-001)

status: ok (measured by tests/netns/n3.sh; qualification_claim=false)
source_commit: c550a663851e2f9e486b9cf79cbe7646664ff0e7
container_image_id: sha256:4832509d6c51bc3d3d858985ce643d9f650e3c76f3dc59cb9e62baf2f7e2f97c
workload_only: this receipt records local relay measurements; it is not a qualification claim
kernel: Linux 7.3.9-0-stable x86_64
os: alpine 3.25.1
host: c4ccc16c5562 cpu=32 load=8.18/7.65/8.15
conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
workload: inner UDP echo 64B 500 samples 1ms spacing over xnet TLS relay.
xnet-relay-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=317.9 rtt_us_p50=435.6 rtt_us_p95=1295.8 rtt_us_max=3518.7 rtt_us_mean=574.529
xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=114 offered_mbps=168.29502032916193
xnet-relay-sink: sink received=276 requested=2000 bytes=331200 elapsed_ms=37 mbps=70.90516263229422
baseline-n0-rtt-file: dev/spike/receipts/adapter-relay-rtt.txt
baseline-n0-tcp-file: dev/spike/receipts/adapter-relay-tcp-1.json
baseline-caveat: N0 baseline measured iperf3 TCP -P4 and netmeasure echo on threadripper with higher host load; RTT workload matches 64B/1ms echo, throughput workload differs (UDP blast vs iperf3 TCP), so numbers are reference only and not a parity claim.
derp-tailscale: unverified (blocker: no pinned offline DERP/Tailscale binary or environment in the --network none container; no invented numbers)
loopback-selftest: /out/n3-loopback-selftest.json
