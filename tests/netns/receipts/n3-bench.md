# N3 relay benchmark receipt (N3-E-BENCH-001)

status: ok (prepared by tests/netns/n3.sh; qualification_claim=false)
kernel: Linux 7.3.9-0-stable x86_64
os: alpine 3.25.1
host: ad1867523dc7 cpu=32 load=7.00/8.54/9.21
conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
workload: inner UDP echo 64B 500 samples 1ms spacing over xnet TLS relay.
xnet-relay-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=230.1 rtt_us_p50=289.8 rtt_us_p95=434.6 rtt_us_max=2700.9 rtt_us_mean=329.173896
xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=113 offered_mbps=169.67821639773464
xnet-relay-sink: sink received=274 requested=2000 bytes=328800 elapsed_ms=32 mbps=79.86976709782799
baseline-n0-rtt-file: dev/spike/receipts/adapter-relay-rtt.txt
baseline-n0-tcp-file: dev/spike/receipts/adapter-relay-tcp-1.json
baseline-caveat: N0 baseline measured iperf3 TCP -P4 and netmeasure echo on threadripper with higher host load; RTT workload matches 64B/1ms echo, throughput workload differs (UDP blast vs iperf3 TCP), so numbers are reference only and not a parity claim.
derp-tailscale: unverified (blocker: no pinned offline DERP/Tailscale binary or environment in the --network none container; no invented numbers)
loopback-selftest: /out/n3-loopback-selftest.json
