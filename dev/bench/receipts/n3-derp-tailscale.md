# N3 DERP/Tailscale relay benchmark receipt (N3-E-BENCH-001)

status: ok (measured by tests/netns/tailscale_bench.sh; qualification_claim=false)
xnet_commit: 4550aa628402771964bdfa3a4094a9b31a69189c
xnet_source_commit: 4550aa628402771964bdfa3a4094a9b31a69189c
container_image_id: sha256:4832509d6c51bc3d3d858985ce643d9f650e3c76f3dc59cb9e62baf2f7e2f97c
workload_only: this receipt records a local DERP/Tailscale comparison; it is not a qualification claim
tailscale_commit: b3c6c81757947c70eb17104a2c5403dfbf3580a5
headscale_commit: 69349bdcd3f301592a8c364491109876859ac257
go_toolchain: go version go1.27.5 linux/amd64 sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
kernel: Linux 7.3.9-0-stable x86_64
os: alpine 3.25.1
host: c79a14ce73e1 cpu=32 load=14.71/10.88/7.55
binaries: tailscale=dc15197c9fa566d3f67a9d19e5dd7ede438fa6682a17e12bfed484222ec66a75 tailscaled=6409ba2da4ca2432df4aeaec7f03f663098ea1b1f7684147ed873c49753d6ddd headscale=80234d121a302bc934c68f783a1d99b93e497f2d0cee908884bfb11a35017f1d derper=d54653f22105cdfc6eb6e4c0a61eeb19cf6d71d7c74d999de0cd5b09d65837b0 tsudp=9459f353be7d962c7d44dbbffb417f3440932f62f708e59a9604c88cb5134373
versions: tailscale=1.107.0-ERR-BuildInfo headscale=headscale version dev derper=1.107.0-ERR-BuildInfo
conditions: isolated netns a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24 over veth bridge; local pinned Headscale (SQLite, local CA TLS, server_url https://headscale.test:50443, derp.urls=[] derp.paths=[local derp.yaml], embedded DERP disabled, logtail disabled); local pinned derper (manual TLS, region 900 code xnetderp, derp.test 10.99.1.3:443, STUN 3478); container --network none; no TUN, no host routes, no public control plane.
derp-only-enforcement: nftables output drop of direct IPv4 UDP between a and b in both directions; direct-drop counters a="packets 11 bytes 1672 drop" b="packets 11 bytes 1672 drop"; control/DERP/STUN to svc 10.99.1.3 allowed.
tailscale-cli-clients: alpha-cli (ns a) and beta-cli (ns b), tailscaled --tun=userspace-networking --login-server=https://headscale.test:50443 --authkey (local preauth) --accept-dns=false; no advertise-routes/exit-node/TUN.
tailscale-cli-ping: pong from beta-cli (100.64.0.2) via DERP(xnetderp) in 1ms
tailscale-cli-status: HostName:alpha-cli,;CurAddr:,;Relay:xnetderp,;HostName:beta-cli,;CurAddr:,;Relay:xnetderp,;
measurement-clients: alpha-bench (ns a) and beta-bench (ns b), pinned tsnet embedded userspace nodes from the same tailscale commit (tsnet userspace netstack ListenPacket/Dial UDP), because plain userspace-networking tailscaled exposes no inbound UDP listener.
workload: inner UDP echo 64B 500 samples 1ms spacing with sequence-tagged payload matched per sample; UDP blast 1200B x2000 one-way paced 1ms per 20 packets.
tailscale-derp-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=56.8 rtt_us_p50=100.4 rtt_us_p95=164.8 rtt_us_max=260.7 rtt_us_mean=104.601
tailscale-derp-echo-server: server received=507
tailscale-derp-client-meta: client-meta: stale_echoes=0 wall_ms=580 samples_sum_ms=52.301
tailscale-derp-rtt-status-alpha: status peer=beta-bench online=true relay="xnetderp" cur_addr="" rx_bytes=0 tx_bytes=0
tailscale-derp-rtt-status-beta: status peer=alpha-bench online=true relay="xnetderp" cur_addr="" rx_bytes=66340 tx_bytes=70260
tailscale-derp-goodput: blast sent=2000 bytes=2400000 elapsed_ms=113 offered_mbps=168.48936028740704
tailscale-derp-sink: sink received=1997 requested=2000 bytes=2396400 elapsed_ms=111 mbps=171.84284156810142
headscale-nodes: ID  NAME         OWNER  IP                             VERSION  ONLINE  APPROVED  LAST SEEN  EXPIRY;1   alpha-cli    bench  100.64.0.1, fd7a:115c:a1e0::1  1.107.0  yes     yes       now        never;2   beta-cli     bench  100.64.0.2, fd7a:115c:a1e0::2  1.107.0  yes     yes       now        never;3   beta-bench   bench  100.64.0.3, fd7a:115c:a1e0::3  1.107.0  yes     yes       now        never;4   alpha-bench  bench  100.64.0.4, fd7a:115c:a1e0::4  1.107.0  yes     yes       now        never;
xnet-comparison-source: fresh same-session tests/netns/n3.sh n3-bench run (prior committed reference dev/bench/receipts/n3-bench.md)
xnet-comparison-host: fe90b4dd712c cpu=32 load=16.84/10.53/7.29
xnet-comparison-conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
xnet-relay-rtt: client sent=500 received=500 failed=0 bytes_tx=32000 rtt_us_min=338.7 rtt_us_p50=545.2 rtt_us_p95=1163.7 rtt_us_max=5739.0 rtt_us_mean=637.773002
xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=113 offered_mbps=168.44457576882667
xnet-relay-sink: sink received=275 requested=2000 bytes=330000 elapsed_ms=35 mbps=73.68633591289472
comparison-rtt-p50: derp_us=100.2 xnet_us=545.2 delta_us=-445.0 ratio=0.184
comparison-goodput: derp_offered_mbps=168.48936028740704 xnet_offered_mbps=168.44457576882667 derp_sink_mbps=171.84284156810142 xnet_sink_mbps=73.68633591289472
caveat-topology: local single-host loopback namespaces, not WAN/cross-network.
caveat-stacks: Tailscale userspace networking (tsnet/gVisor netstack, WireGuard-go, DERP TLS framing) vs xnet kernel WireGuard + userspace adapter + XSH TLS relay; matched workload shape only, not a parity claim.
caveat-payload: 8-byte sequence number embedded in 64B echo payloads (payload size unchanged); stale warmup echoes are discarded.
caveat-warmup: pre-timing warmup exchanges may produce extra echoed warmup packets (echo-server received=507 includes 2 retry duplicates); samples=500 excludes warmup.
caveat-load: host load recorded above; xnet comparison load recorded in its own receipt.
caveat-mtu: xnet kernel WireGuard MTU 1420 vs Tailscale userspace netstack default MTU 1280 (tstun.DefaultTUNMTU).
caveat-lab: local Headscale/derper lab with generated CA and derper --verify-clients=false; no public Tailscale service contacted.
