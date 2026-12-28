# N5-E-BENCH-001 performance receipt

status: ok (qualification_claim=false)
case: N5-E-BENCH-001
generated_at: 2026-12-28T09:29:32Z
source_commit: 5d5e692cf7534c3856d6cf076899b9b4ed3b4a6c
origin_main: 51c7097a20d6e6322ed708686cdca463ae76d765
worktree_dirty: false
smoke: false
samples: 200
uncontended: true (rule: load1 <= cpus / 4.0 before and after; 1-min load <= 1.0 per 4 cores)
contended_reason: 
sentry: cpus=18 load_before=3.98/4.75/5.48 load_after=2.36/3.99/5.10 threshold=4.50 uncontended=true
threadripper: cpus=32 load_before=4.64/4.92/10.67 load_after=4.28/4.73/9.98 threshold=8.00 uncontended=true
local_aarch64_docker: engine=unix:///Users/josh/.local/share/ctrs/run/docker.sock arch=aarch64 os=Ctrs cpus=17 load_before=0.00/0.00/0.00 load_after=0.00/0.00/0.00 threshold=4.25 uncontended=true
native-driver-selftests: kind=selftest, qualification_claim=false (loopback-udp driver sanity only, not product performance claims)
selftest-sentry-macos-arm64: receipt=dev/bench/receipts/n5-native-sentry-macos-arm64.json xsh=e8b9e337bd7b75e2fe2e7a88faad4620fb7ffe444a32af971cbd27a743ea70a7 workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=75083 p95_ns=89834
selftest-local-alpine-aarch64: receipt=dev/bench/receipts/n5-native-local-alpine-aarch64.json image=alpine:3.25 id=sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e xsh=bdf6f05f73173a90b2373b4a9ed38139b482fdeca7a2f023bfbc199a81f71fc4 workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=9041 p95_ns=10875
selftest-threadripper-alpine-x86_64: receipt=dev/bench/receipts/n5-native-threadripper-alpine-x86_64.json image=xnet-netns:alpine3.25-n3 id=sha256:292ebc82cd5a74cbf524b52089836b2a1686a3ce5f8e8767a75abc3b5c65d30b xsh=b45f096f9ef065e94fb0ab8650437fc42a529ec2dfc43b5434a0268946285dfa workload=64B/mtu=1280/samples=200 completed=200 failed=0 median_ns=13936 p95_ns=14347
matched-mtu-rerun: receipt=dev/bench/receipts/n3-derp-tailscale-mtu-matched.md json=dev/bench/receipts/n3-derp-tailscale-mtu-matched.json qualification_claim=false mtu=1420 tsnet_requested=1420 tsnet_effective=1420
derp-rtt-p50-us: 64.5 (host=a2164c7115ff load1=4.13)
xnet-rtt-p50-us: 360.7 (host=a7acc22b2318 load1=4.41)
derp-goodput: offered_mbps=166.96765485197744 sink_mbps=170.4406773609414
xnet-goodput: offered_mbps=163.32916838282804 sink_mbps=79.6149252985079
xnet-relay-rtt-line: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=260.4 rtt_us_p50=360.7 rtt_us_p95=2286.8 rtt_us_max=5211.0 rtt_us_mean=657.537858
xnet-relay-goodput-line: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=117 offered_mbps=163.32916838282804
xnet-relay-sink-line: sink received=276 requested=2000 bytes=331200 elapsed_ms=33 mbps=79.6149252985079
xnet-relay-conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
exploratory-relay-queue-probe: receipt=dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt kind=exploratory (no parity claim)
exploratory-relay-queue-probe-line: probe name=unpaced-2000 payload_bytes=1200 count=2000 pace_batch=0 pace_ms=0 queue_limit_bytes=262144 server forwarded_frames=719 forwarded_bytes=874304 rejections=1281 backpressure=1281
exploratory-relay-queue-probe-line: probe name=unpaced-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=47 error=none
exploratory-relay-queue-probe-line: probe name=unpaced-2000 receiver received=719 requested=2000 bytes=862800 elapsed_ms=2304
exploratory-relay-queue-probe-line: probe name=unpaced-200 payload_bytes=1200 count=200 pace_batch=0 pace_ms=0 queue_limit_bytes=262144 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=unpaced-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=4 error=none
exploratory-relay-queue-probe-line: probe name=unpaced-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=24
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 payload_bytes=1200 count=200 pace_batch=1 pace_ms=1 queue_limit_bytes=262144 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=220 error=none
exploratory-relay-queue-probe-line: probe name=paced-b1-1ms-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=220
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 payload_bytes=1200 count=2000 pace_batch=1 pace_ms=2 queue_limit_bytes=262144 server forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=4218 error=none
exploratory-relay-queue-probe-line: probe name=paced-b1-2ms-2000 receiver received=2000 requested=2000 bytes=2400000 elapsed_ms=4216
operator_load_context: operator note added after measurement: sentry carried an unrelated ~2.8-core XSQLITE tractability-5 score run during the quiet window; measured load1 stayed inside the gate (sentry 3.98 before / 2.36 after on 18 CPUs; threadripper 4.64/4.28 on 32 CPUs with residual fleet load; ctrs aarch64 VM load 0.00)
