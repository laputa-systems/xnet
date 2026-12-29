# DERP/Tailscale relay benchmark receipt (N3-E-BENCH-001; N5-E-BENCH-001 matched-MTU rerun)

status: ok (measured by tests/netns/tailscale_bench.sh; qualification_claim=false)
receipt-prefix: n6-adapter-xsh-mtu-matched
xnet_commit: a6d821ed656ed316a882e89272ca47321b9b7bc6
xnet_source_commit: 074c3725be21ebae7a589cee52199d9bbda7501a
container_image_id: sha256:0205a063e504c42430dfa57611244499d75b377b30de3bc5ef90b994c87c7048
workload_only: this receipt records a local DERP/Tailscale comparison; it is not a qualification claim
tailscale_commit: b3c6c81757947c70eb17104a2c5403dfbf3580a5
headscale_commit: 69349bdcd3f301592a8c364491109876859ac257
go_toolchain: go version go1.27.5 linux/amd64 sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
kernel: Linux 7.3.9-0-stable x86_64
os: alpine 3.25.1
host: d6c51fdf50ec cpu=32 load=0.90/3.11/6.45
binaries: tailscale=dc15197c9fa566d3f67a9d19e5dd7ede438fa6682a17e12bfed484222ec66a75 tailscaled=6409ba2da4ca2432df4aeaec7f03f663098ea1b1f7684147ed873c49753d6ddd headscale=80234d121a302bc934c68f783a1d99b93e497f2d0cee908884bfb11a35017f1d derper=d54653f22105cdfc6eb6e4c0a61eeb19cf6d71d7c74d999de0cd5b09d65837b0 tsudp=1c0f3c0b375eca1ed481d7a33ac698315f3f809a8e0ccdd2091de82544b10215
versions: tailscale=1.107.0-ERR-BuildInfo headscale=headscale version dev derper=1.107.0-ERR-BuildInfo
conditions: isolated netns a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24 over veth bridge; local pinned Headscale (SQLite, local CA TLS, server_url https://headscale.test:50443, derp.urls=[] derp.paths=[local derp.yaml], embedded DERP disabled, logtail disabled); local pinned derper (manual TLS, region 900 code xnetderp, derp.test 10.99.1.3:443, STUN 3478); container --network none; no TUN, no host routes, no public control plane.
derp-only-enforcement: nftables output drop of direct IPv4 UDP between a and b in both directions; direct-drop counters a="packets 17 bytes 2584 drop" b="packets 18 bytes 2736 drop"; control/DERP/STUN to svc 10.99.1.3 allowed.
tailscale-cli-clients: alpha-cli (ns a) and beta-cli (ns b), tailscaled --tun=userspace-networking --login-server=https://headscale.test:50443 --authkey (local preauth) --accept-dns=false; no advertise-routes/exit-node/TUN.
tailscale-cli-ping: pong from beta-cli (100.64.0.2) via DERP(xnetderp) in 0s
tailscale-cli-status: HostName:alpha-cli,;CurAddr:,;Relay:xnetderp,;HostName:beta-cli,;CurAddr:,;Relay:xnetderp,;
measurement-clients: alpha-bench (ns a) and beta-bench (ns b), pinned tsnet embedded userspace nodes from the same tailscale commit (tsnet userspace netstack ListenPacket/Dial UDP), because plain userspace-networking tailscaled exposes no inbound UDP listener.
workload: inner UDP echo 64B 500 samples 1ms spacing with sequence-tagged payload matched per sample; UDP blast 1200B x2000 one-way paced 1000us per 20 packets.
tsnet-mtu: requested=1420 effective_client=1420 effective_server=1420 knob=TS_DEBUG_MTU read via tstun.DefaultTUNMTU()
tailscale-derp-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=46.1 rtt_us_p50=74.0 rtt_us_p95=141.3 rtt_us_max=242.9 rtt_us_mean=82.039
tailscale-derp-echo-server: server received=507
tailscale-derp-client-meta: client-meta: stale_echoes=0 wall_ms=568 samples_sum_ms=41.019
tailscale-derp-rtt-status-alpha: status peer=beta-bench online=true relay="xnetderp" cur_addr="" rx_bytes=0 tx_bytes=0
tailscale-derp-rtt-status-beta: status peer=alpha-bench online=true relay="xnetderp" cur_addr="" rx_bytes=66340 tx_bytes=70260
tailscale-derp-goodput: blast sent=2000 bytes=2400000 elapsed_ms=114 offered_mbps=168.2669540502649 batch=20 spacing_us=1000
tailscale-derp-sink: sink received=2000 requested=2000 bytes=2400000 elapsed_ms=111 mbps=171.81209591159694
exploratory-enabled: true (burst/queue probes only; no parity claim, not qualification data)
exploratory-ts-narrow-unpaced-goodput: blast sent=200 bytes=240000 elapsed_ms=0 offered_mbps=4132.284766073942 batch=0 spacing_us=0
exploratory-ts-narrow-unpaced-sink: sink received=47 requested=200 bytes=56400 elapsed_ms=0 mbps=1643.524252181895
exploratory-ts-paced-goodput: blast sent=2000 bytes=2400000 elapsed_ms=436 offered_mbps=44.03618446855838 batch=5 spacing_us=1000
exploratory-ts-paced-sink: sink received=2000 requested=2000 bytes=2400000 elapsed_ms=433 mbps=44.281468141005845
headscale-nodes: ID  NAME         OWNER  IP                             VERSION  ONLINE  APPROVED  LAST SEEN  EXPIRY;1   alpha-cli    bench  100.64.0.1, fd7a:115c:a1e0::1  1.107.0  yes     yes       now        never;2   beta-cli     bench  100.64.0.2, fd7a:115c:a1e0::2  1.107.0  yes     yes       now        never;3   beta-bench   bench  100.64.0.3, fd7a:115c:a1e0::3  1.107.0  yes     yes       now        never;4   alpha-bench  bench  100.64.0.4, fd7a:115c:a1e0::4  1.107.0  yes     yes       now        never;
xnet-comparison-source: fresh same-session tests/netns/n3.sh n3-bench run (prior committed reference dev/bench/receipts/n3-bench.md)
xnet-comparison-host: 323652b3b353 cpu=32 load=1.14/3.77/6.93
xnet-comparison-conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
xnet-relay-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=341.9 rtt_us_p50=438.4 rtt_us_p95=738.8 rtt_us_max=3065.3 rtt_us_mean=504.773248
xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=113 offered_mbps=169.01171298705543
xnet-relay-sink: sink received=2000 requested=2000 bytes=2400000 elapsed_ms=113 mbps=169.22903815873306
comparison-rtt-p50: derp_us=74.0 xnet_us=438.4 delta_us=-364.4 ratio=0.169
comparison-goodput: derp_offered_mbps=168.2669540502649 xnet_offered_mbps=169.01171298705543 derp_sink_mbps=171.81209591159694 xnet_sink_mbps=169.22903815873306
caveat-topology: local single-host loopback namespaces, not WAN/cross-network.
caveat-stacks: Tailscale userspace networking (tsnet/gVisor netstack, WireGuard-go, DERP TLS framing) vs xnet kernel WireGuard + userspace adapter + XSH TLS relay; matched workload shape only, not a parity claim.
caveat-payload: 8-byte sequence number embedded in 64B echo payloads (payload size unchanged); stale warmup echoes are discarded.
caveat-warmup: pre-timing warmup exchanges (warmup=5) may produce extra echoed warmup packets; samples=500 excludes warmup.
caveat-load: host load recorded above; xnet comparison load recorded in its own receipt.
caveat-mtu: MTU matched at 1420 for the measured workload: xnet kernel WireGuard MTU 1420 and Tailscale userspace netstack MTU 1420 set through TS_DEBUG_MTU and observed in tsudp as tstun.DefaultTUNMTU=1420; stacks still differ (kernel WireGuard vs gVisor netstack/WireGuard-go)
caveat-lab: local Headscale/derper lab with generated CA and derper --verify-clients=false; no public Tailscale service contacted.
exploratory-relay-queue-probe: probe name=unpaced-2000 payload_bytes=1200 count=2000 pace_batch=0 pace_ms=0 queue_limit_bytes=1048576 server forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0
exploratory-relay-queue-probe: probe name=unpaced-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=42 error=none
exploratory-relay-queue-probe: probe name=unpaced-2000 receiver received=2000 requested=2000 bytes=2400000 elapsed_ms=106
exploratory-relay-queue-probe: probe name=unpaced-200 payload_bytes=1200 count=200 pace_batch=0 pace_ms=0 queue_limit_bytes=1048576 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe: probe name=unpaced-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=3 error=none
exploratory-relay-queue-probe: probe name=unpaced-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=10
exploratory-relay-queue-probe: probe name=paced-b1-1ms-200 payload_bytes=1200 count=200 pace_batch=1 pace_ms=1 queue_limit_bytes=1048576 server forwarded_frames=200 forwarded_bytes=243200 rejections=0 backpressure=0
exploratory-relay-queue-probe: probe name=paced-b1-1ms-200 sender sent=200 requested=200 bytes=240000 elapsed_ms=215 error=none
exploratory-relay-queue-probe: probe name=paced-b1-1ms-200 receiver received=200 requested=200 bytes=240000 elapsed_ms=214
exploratory-relay-queue-probe: probe name=paced-b1-2ms-2000 payload_bytes=1200 count=2000 pace_batch=1 pace_ms=2 queue_limit_bytes=1048576 server forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0
exploratory-relay-queue-probe: probe name=paced-b1-2ms-2000 sender sent=2000 requested=2000 bytes=2400000 elapsed_ms=4175 error=none
exploratory-relay-queue-probe: probe name=paced-b1-2ms-2000 receiver received=2000 requested=2000 bytes=2400000 elapsed_ms=4173
