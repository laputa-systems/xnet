# N3 relay benchmark receipt (N3-E-BENCH-001)

status: ok (measured by tests/netns/n3.sh; qualification_claim=false)
source_commit: 074c372
container_image_id: sha256:aafdfb8c6415eee0d622c1b25f43c45dcb4a54a940acd5416307d5656e8aac4e
workload_only: this receipt records local relay measurements; it is not a qualification claim
kernel: Linux 7.3.9-0-stable x86_64
os: alpine 3.25.1
host: 184db06842f7 cpu=32 load=5.38/10.20/13.87
conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
workload: inner UDP echo 64B 500 samples 1ms spacing over xnet TLS relay.
xnet-relay-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=446.3 rtt_us_p50=534.7 rtt_us_p95=1023.5 rtt_us_max=3387.6 rtt_us_mean=643.4092360000001
xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=115 offered_mbps=165.92506946578342
xnet-relay-sink: sink received=2000 requested=2000 bytes=2400000 elapsed_ms=138 mbps=138.9438120993357
xnet-relay-adapter-alpha: from_wg_pkts=2502;from_wg_bytes=2592228;from_underlay_pkts=502;from_underlay_bytes=64172;drops=0;oversized=0;relay_connects=1;relay_errors=0;relay_frames_tx=2503;relay_frames_rx=503;mode=relay;peer=;
xnet-relay-adapter-beta: from_wg_pkts=502;from_wg_bytes=64172;from_underlay_pkts=2502;from_underlay_bytes=2592228;drops=0;oversized=0;relay_connects=1;relay_errors=0;relay_frames_tx=503;relay_frames_rx=2503;mode=relay;peer=;
xnet-relay-adapter-cpu: alpha_ms=118 beta_ms=126 blast_payload_bytes=2400000 blast_payload_mib=2.288 alpha_cpu_ms_per_mib=51.57 beta_cpu_ms_per_mib=55.07
xnet-adapter-mode: xsh
xnet-relay-summary: accepted=2 binds=2 rejections=0 forwarded_frames=3004 forwarded_bytes=2704464 backpressure=0
baseline-n0-rtt-file: dev/spike/receipts/adapter-relay-rtt.txt
baseline-n0-tcp-file: dev/spike/receipts/adapter-relay-tcp-1.json
baseline-caveat: N0 baseline measured iperf3 TCP -P4 and netmeasure echo on threadripper with higher host load; RTT workload matches 64B/1ms echo, throughput workload differs (UDP blast vs iperf3 TCP), so numbers are reference only and not a parity claim.
derp-tailscale: unverified (blocker: no pinned offline DERP/Tailscale binary or environment in the --network none container; no invented numbers)
loopback-selftest: /out/n3-loopback-selftest.json
