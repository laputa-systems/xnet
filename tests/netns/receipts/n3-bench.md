# N3 relay benchmark receipt (N3-E-BENCH-001)

status: ok (measured by tests/netns/n3.sh; qualification_claim=false)
source_commit: 9715c33699b4b84ba94b4a8311f798dfb309b81d
container_image_id: sha256:1f53623befaee97c9fb6b38b3b1157e46291d9483104f250e2ddb86233a2c3ab
workload_only: this receipt records local relay measurements; it is not a qualification claim
kernel: Linux 7.3.9-0-stable x86_64
os: alpine 3.25.1
host: 0fb595509318 cpu=32 load=31.54/30.61/27.14
conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
workload: inner UDP echo 64B 500 samples 1ms spacing over xnet TLS relay.
xnet-relay-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=710.4 rtt_us_p50=1941.4 rtt_us_p95=6105.5 rtt_us_max=10939.9 rtt_us_mean=2589.303272
xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=127 offered_mbps=150.86779627881438
xnet-relay-sink: sink received=276 requested=2000 bytes=331200 elapsed_ms=78 mbps=33.56826303166568
baseline-n0-rtt-file: dev/spike/receipts/adapter-relay-rtt.txt
baseline-n0-tcp-file: dev/spike/receipts/adapter-relay-tcp-1.json
baseline-caveat: N0 baseline measured iperf3 TCP -P4 and netmeasure echo on threadripper with higher host load; RTT workload matches 64B/1ms echo, throughput workload differs (UDP blast vs iperf3 TCP), so numbers are reference only and not a parity claim.
derp-tailscale: unverified (blocker: no pinned offline DERP/Tailscale binary or environment in the --network none container; no invented numbers)
loopback-selftest: /out/n3-loopback-selftest.json
