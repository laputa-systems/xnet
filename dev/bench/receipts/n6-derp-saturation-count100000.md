# DERP/Tailscale relay benchmark receipt (N3-E-BENCH-001; N5-E-BENCH-001 matched-MTU rerun)

status: ok (measured by tests/netns/tailscale_bench.sh; qualification_claim=false)
receipt-prefix: n6-derp-saturation-count100000
xnet_commit: b8b6682ff3e4715e10e6a82f55da4811ba736905
xnet_source_commit: 078771439256dbdf4dfd44cd11c03eea888b15bd
container_image_id: sha256:63eaa9562112946147646bb5c8993aa029c623b726e4d0b86666870c514f964e
workload_only: this receipt records a local DERP/Tailscale comparison; it is not a qualification claim
tailscale_commit: b3c6c81757947c70eb17104a2c5403dfbf3580a5
headscale_commit: 69349bdcd3f301592a8c364491109876859ac257
go_toolchain: go version go1.27.5 linux/amd64 sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
kernel: Linux 7.3.9-0-stable x86_64
os: alpine 3.25.1
host: 3df9098bcf01 cpu=32 load=12.52/10.55/10.55
binaries: tailscale=dc15197c9fa566d3f67a9d19e5dd7ede438fa6682a17e12bfed484222ec66a75 tailscaled=6409ba2da4ca2432df4aeaec7f03f663098ea1b1f7684147ed873c49753d6ddd headscale=80234d121a302bc934c68f783a1d99b93e497f2d0cee908884bfb11a35017f1d derper=d54653f22105cdfc6eb6e4c0a61eeb19cf6d71d7c74d999de0cd5b09d65837b0 tsudp=1c0f3c0b375eca1ed481d7a33ac698315f3f809a8e0ccdd2091de82544b10215
versions: tailscale=1.107.0-ERR-BuildInfo headscale=headscale version dev derper=1.107.0-ERR-BuildInfo
conditions: isolated netns a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24 over veth bridge; local pinned Headscale (SQLite, local CA TLS, server_url https://headscale.test:50443, derp.urls=[] derp.paths=[local derp.yaml], embedded DERP disabled, logtail disabled); local pinned derper (manual TLS, region 900 code xnetderp, derp.test 10.99.1.3:443, STUN 3478); container --network none; no TUN, no host routes, no public control plane.
derp-only-enforcement: nftables output drop of direct IPv4 UDP between a and b in both directions; direct-drop counters a="packets 10 bytes 1520 drop" b="packets 10 bytes 1520 drop"; control/DERP/STUN to svc 10.99.1.3 allowed.
tailscale-cli-clients: alpha-cli (ns a) and beta-cli (ns b), tailscaled --tun=userspace-networking --login-server=https://headscale.test:50443 --authkey (local preauth) --accept-dns=false; no advertise-routes/exit-node/TUN.
tailscale-cli-ping: pong from beta-cli (100.64.0.2) via DERP(xnetderp) in 1ms
tailscale-cli-status: HostName:alpha-cli,;CurAddr:,;Relay:xnetderp,;HostName:beta-cli,;CurAddr:,;Relay:xnetderp,;
measurement-clients: alpha-bench (ns a) and beta-bench (ns b), pinned tsnet embedded userspace nodes from the same tailscale commit (tsnet userspace netstack ListenPacket/Dial UDP), because plain userspace-networking tailscaled exposes no inbound UDP listener.
workload: inner UDP echo 64B 500 samples 1ms spacing with sequence-tagged payload matched per sample; UDP blast 1200B x100000 one-way unpaced (batch=0 spacing_us=0).
tsnet-mtu: requested=1420 effective_client=1420 effective_server=1420 knob=TS_DEBUG_MTU read via tstun.DefaultTUNMTU()
tailscale-derp-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=91.9 rtt_us_p50=231.8 rtt_us_p95=306.3 rtt_us_max=351.7 rtt_us_mean=229.864
tailscale-derp-echo-server: server received=507
tailscale-derp-client-meta: client-meta: stale_echoes=0 wall_ms=645 samples_sum_ms=114.932
tailscale-derp-rtt-status-alpha: status peer=beta-bench online=true relay="xnetderp" cur_addr="" rx_bytes=0 tx_bytes=0
tailscale-derp-rtt-status-beta: status peer=alpha-bench online=true relay="xnetderp" cur_addr="" rx_bytes=66340 tx_bytes=70260
tailscale-derp-goodput: blast sent=100000 bytes=120000000 elapsed_ms=568 offered_mbps=1690.0816327033613 batch=0 spacing_us=0
tailscale-derp-sink: sink received=98103 requested=100000 bytes=117723600 elapsed_ms=586 mbps=1604.9361237625167
exploratory-enabled: false (burst/queue probes only; no parity claim, not qualification data)
exploratory-ts-narrow-unpaced-goodput: skipped
exploratory-ts-narrow-unpaced-sink: skipped
exploratory-ts-paced-goodput: skipped
exploratory-ts-paced-sink: skipped
headscale-nodes: ID  NAME         OWNER  IP                             VERSION  ONLINE  APPROVED  LAST SEEN  EXPIRY;1   alpha-cli    bench  100.64.0.1, fd7a:115c:a1e0::1  1.107.0  yes     yes       now        never;2   beta-cli     bench  100.64.0.2, fd7a:115c:a1e0::2  1.107.0  yes     yes       now        never;3   beta-bench   bench  100.64.0.3, fd7a:115c:a1e0::3  1.107.0  yes     yes       now        never;4   alpha-bench  bench  100.64.0.4, fd7a:115c:a1e0::4  1.107.0  yes     yes       now        never;
xnet-comparison-source: dev/bench/receipts/n3-bench.md
xnet-comparison-host: f6f948a75712 cpu=32 load=6.13/7.56/13.90
xnet-comparison-conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
xnet-relay-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=239.0 rtt_us_p50=369.3 rtt_us_p95=936.3 rtt_us_max=3599.3 rtt_us_mean=467.726474
xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=114 offered_mbps=167.52998123524603
xnet-relay-sink: sink received=2000 requested=2000 bytes=2400000 elapsed_ms=134 mbps=143.2441877999343
comparison-rtt-p50: derp_us=231.3 xnet_us=369.3 delta_us=-138.0 ratio=0.626
comparison-goodput: derp_offered_mbps=1690.0816327033613 xnet_offered_mbps=167.52998123524603 derp_sink_mbps=1604.9361237625167 xnet_sink_mbps=143.2441877999343
caveat-topology: local single-host loopback namespaces, not WAN/cross-network.
caveat-stacks: Tailscale userspace networking (tsnet/gVisor netstack, WireGuard-go, DERP TLS framing) vs xnet kernel WireGuard + userspace adapter + XSH TLS relay; matched workload shape only, not a parity claim.
caveat-payload: 8-byte sequence number embedded in 64B echo payloads (payload size unchanged); stale warmup echoes are discarded.
caveat-warmup: pre-timing warmup exchanges (warmup=5) may produce extra echoed warmup packets; samples=500 excludes warmup.
caveat-load: host load recorded above; xnet comparison load recorded in its own receipt.
caveat-mtu: MTU matched at 1420 for the measured workload: xnet kernel WireGuard MTU 1420 and Tailscale userspace netstack MTU 1420 set through TS_DEBUG_MTU and observed in tsudp as tstun.DefaultTUNMTU=1420; stacks still differ (kernel WireGuard vs gVisor netstack/WireGuard-go)
caveat-lab: local Headscale/derper lab with generated CA and derper --verify-clients=false; no public Tailscale service contacted.
