# N5-E-BENCH-001 performance receipt

status: contended (qualification_claim=false)
case: N5-E-BENCH-001
generated_at: 2026-12-28T16:41:05Z
source_commit: d923a5593de5c013faf0c6f291d5f6bd591dfea5
origin_main: d923a5593de5c013faf0c6f291d5f6bd591dfea5
worktree_dirty: false
smoke: false
samples: 200
uncontended: false (rule: load1 <= cpus / 4.0 before and after; 1-min load <= 1.0 per 4 cores)
contended_reason: sentry load1=11.30 exceeds 4.50 (cpus=18); sentry load1=8.57 after measurement exceeds 4.50 (cpus=18); threadripper load1=9.77 after measurement exceeds 8.00 (cpus=32)
sentry: cpus=18 load_before=11.30/12.54/13.82 load_after=8.57/11.79/13.43 threshold=4.50 uncontended=false
threadripper: cpus=32 load_before=6.46/10.35/16.16 load_after=9.77/10.45/15.65 threshold=8.00 uncontended=false
native-driver-selftests: kind=selftest, qualification_claim=false (loopback-udp driver sanity only, not product performance claims)
selftest-sentry-macos-arm64: receipt=dev/bench/receipts/n5-native-sentry-macos-arm64.json xsh=6148778b1df3a326fc38a6336c5702f77cec4c6a7bb23266597d41084ca49e92 workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=75083 p95_ns=89834
selftest-local-alpine-aarch64: receipt=dev/bench/receipts/n5-native-local-alpine-aarch64.json image=alpine:3.25 id=unavailable xsh=38eb927f635c53912f57f49a7f581aa45a57a5b55f1345fd961ea6a69f800aeb workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=9041 p95_ns=10875
selftest-threadripper-alpine-x86_64: receipt=dev/bench/receipts/n5-native-threadripper-alpine-x86_64.json image=xnet-netns:alpine3.25-n3 id=unavailable xsh=97807843b025a8194718a85f7beb5da2a6678261fa739e20995b1ab5bb6d4ad8 workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=13936 p95_ns=14347
matched-mtu-rerun: receipt=dev/bench/receipts/n3-derp-tailscale-mtu-matched.md json=dev/bench/receipts/n3-derp-tailscale-mtu-matched.json qualification_claim=false mtu=1420 tsnet_requested=1420 tsnet_effective=1420
derp-rtt-p50-us: 183.0 (host=14161234d704 load1=9.32)
xnet-rtt-p50-us: 503.2 (host=6e978de8c3dd load1=6.90)
derp-goodput: offered_mbps=168.2924757038914 sink_mbps=173.65208403393356
xnet-goodput: offered_mbps=168.747384909911 sink_mbps=107.74646741159226
xnet-relay-rtt-line: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=286.1 rtt_us_p50=503.2 rtt_us_p95=1784.2 rtt_us_max=4515.8 rtt_us_mean=684.4105559999999
xnet-relay-goodput-line: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=113 offered_mbps=168.747384909911
xnet-relay-sink-line: sink received=842 requested=2000 bytes=1010400 elapsed_ms=75 mbps=107.74646741159226
xnet-relay-conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
exploratory-relay-queue-probe: receipt=dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt kind=exploratory (no parity claim)
exploratory-relay-queue-probe-line: probe name=unpaced-2000 payload_bytes=1200 count=2000 pace_batch=0 pace_ms=0 queue_limit_bytes=1048576 server forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=unpaced-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=79 error=none
exploratory-relay-queue-probe-line: probe name=unpaced-2000 receiver received=2000 requested=2000 bytes=2400000 elapsed_ms=248
exploratory-relay-queue-probe-line: probe name=unpaced-200 payload_bytes=1200 count=200 pace_batch=0 pace_ms=0 queue_limit_bytes=1048576 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=unpaced-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=7 error=none
exploratory-relay-queue-probe-line: probe name=unpaced-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=23
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 payload_bytes=1200 count=200 pace_batch=1 pace_ms=1 queue_limit_bytes=1048576 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=220 error=none
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=219
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 payload_bytes=1200 count=2000 pace_batch=1 pace_ms=2 queue_limit_bytes=1048576 server forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=4229 error=none
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 receiver received=2000 requested=2000 bytes=2400000 elapsed_ms=4228
