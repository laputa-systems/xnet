# N5-E-BENCH-001 performance receipt

status: ok (qualification_claim=false)
case: N5-E-BENCH-001
generated_at: 2026-12-28T16:45:32Z
source_commit: e9a8b2c99724c26cb470ef166107b65ad33affd8
origin_main: d923a5593de5c013faf0c6f291d5f6bd591dfea5
worktree_dirty: false
smoke: false
samples: 200
uncontended: true (rule: load1 <= cpus / 4.0 before and after; 1-min load <= 1.0 per 4 cores)
contended_reason: 
sentry: cpus=18 load_before=1.73/7.18/11.19 load_after=1.69/5.75/10.23 threshold=4.50 uncontended=true
threadripper: cpus=32 load_before=7.11/9.54/14.44 load_after=5.19/8.30/13.54 threshold=8.00 uncontended=true
native-driver-selftests: kind=selftest, qualification_claim=false (loopback-udp driver sanity only, not product performance claims)
selftest-sentry-macos-arm64: receipt=dev/bench/receipts/n5-native-sentry-macos-arm64.json xsh=6148778b1df3a326fc38a6336c5702f77cec4c6a7bb23266597d41084ca49e92 workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=75083 p95_ns=89834
selftest-local-alpine-aarch64: receipt=dev/bench/receipts/n5-native-local-alpine-aarch64.json image=alpine:3.25 id=unavailable xsh=38eb927f635c53912f57f49a7f581aa45a57a5b55f1345fd961ea6a69f800aeb workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=9041 p95_ns=10875
selftest-threadripper-alpine-x86_64: receipt=dev/bench/receipts/n5-native-threadripper-alpine-x86_64.json image=xnet-netns:alpine3.25-n3 id=unavailable xsh=97807843b025a8194718a85f7beb5da2a6678261fa739e20995b1ab5bb6d4ad8 workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=13936 p95_ns=14347
matched-mtu-rerun: receipt=dev/bench/receipts/n3-derp-tailscale-mtu-matched.md json=dev/bench/receipts/n3-derp-tailscale-mtu-matched.json qualification_claim=false mtu=1420 tsnet_requested=1420 tsnet_effective=1420
derp-rtt-p50-us: 138.5 (host=931af45e7811 load1=5.21)
xnet-rtt-p50-us: 328.6 (host=5da4d652e05e load1=6.14)
derp-goodput: offered_mbps=166.7147245014865 sink_mbps=170.53763033132753
xnet-goodput: offered_mbps=165.246423858678 sink_mbps=108.26169371476794
xnet-relay-rtt-line: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=250.4 rtt_us_p50=328.6 rtt_us_p95=766.5 rtt_us_max=3014.1 rtt_us_mean=402.663792
xnet-relay-goodput-line: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=116 offered_mbps=165.246423858678
xnet-relay-sink-line: sink received=842 requested=2000 bytes=1010400 elapsed_ms=74 mbps=108.26169371476794
xnet-relay-conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
exploratory-relay-queue-probe: receipt=dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt kind=exploratory (no parity claim)
exploratory-relay-queue-probe-line: probe name=unpaced-2000 payload_bytes=1200 count=2000 pace_batch=0 pace_ms=0 queue_limit_bytes=1048576 server forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=unpaced-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=48 error=none
exploratory-relay-queue-probe-line: probe name=unpaced-2000 receiver received=2000 requested=2000 bytes=2400000 elapsed_ms=196
exploratory-relay-queue-probe-line: probe name=unpaced-200 payload_bytes=1200 count=200 pace_batch=0 pace_ms=0 queue_limit_bytes=1048576 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=unpaced-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=4 error=none
exploratory-relay-queue-probe-line: probe name=unpaced-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=17
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 payload_bytes=1200 count=200 pace_batch=1 pace_ms=1 queue_limit_bytes=1048576 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=215 error=none
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=214
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 payload_bytes=1200 count=2000 pace_batch=1 pace_ms=2 queue_limit_bytes=1048576 server forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=4167 error=none
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 receiver received=2000 requested=2000 bytes=2400000 elapsed_ms=4165
