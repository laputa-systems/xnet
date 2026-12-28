// Dev-only UDP workload harness over Tailscale userspace networking (tsnet)
// for the N3 DERP comparison. Same wire workload as tests/netns/net_bench:
//   echo-server/echo-client: 64B UDP echo with 1ms spacing
//   sink/blast: 1200B x 2000 one-way UDP blast
// Every echo packet carries an 8-byte sequence number in the payload so the
// client only measures round trips whose echo matches the current packet;
// echoes left over from path setup are discarded. State is persisted in
// --dir so multiple phases reuse one tailnet node.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"tailscale.com/net/tstun"
	"tailscale.com/tsnet"
)

type config struct {
	mode        string
	dir         string
	hostname    string
	controlURL  string
	authKey     string
	port        int
	peer        string
	peerHost    string
	payload     int
	count       int
	intervalUS  int
	warmup         int
	idleTimeout    int
	statusOut      string
	connectWait    time.Duration
	mtu            int
	blastBatch     int
	blastSpacingUS int
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// reportMTU prints the MTU the tsnet userspace netstack was built with. It is
// read from tstun.DefaultTUNMTU so TS_DEBUG_MTU, when set via --mtu, is
// observed rather than assumed.
func reportMTU(cfg config) {
	fmt.Printf("mtu effective=%d requested=%d\n", uint32(tstun.DefaultTUNMTU()), cfg.mtu)
	_ = os.Stdout.Sync()
}

func startServer(cfg config) *tsnet.Server {
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "tsnet["+cfg.hostname+"] "+format+"\n", args...)
	}
	srv := &tsnet.Server{
		Dir:        cfg.dir,
		Hostname:   cfg.hostname,
		AuthKey:    cfg.authKey,
		ControlURL: cfg.controlURL,
		Logf:       logf,
		UserLogf:   logf,
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.connectWait)
	defer cancel()
	if _, err := srv.Up(ctx); err != nil {
		fatal("tsnet up failed: %v", err)
	}
	return srv
}

func selfIP4(srv *tsnet.Server) string {
	ip4, _ := srv.TailscaleIPs()
	if !ip4.IsValid() {
		fatal("no tailnet IPv4 address assigned")
	}
	return ip4.String()
}

type peerPath struct {
	Hostname string
	Online   bool
	Relay    string
	CurAddr  string
	RxBytes  int64
	TxBytes  int64
}

func currentPaths(ctx context.Context, srv *tsnet.Server) []peerPath {
	lc, err := srv.LocalClient()
	if err != nil {
		fatal("LocalClient: %v", err)
	}
	st, err := lc.Status(ctx)
	if err != nil {
		fatal("Status: %v", err)
	}
	var out []peerPath
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		out = append(out, peerPath{
			Hostname: p.HostName,
			Online:   p.Online,
			Relay:    p.Relay,
			CurAddr:  p.CurAddr,
			RxBytes:  p.RxBytes,
			TxBytes:  p.TxBytes,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

func writeStatus(ctx context.Context, srv *tsnet.Server, outPath string) {
	if outPath == "" {
		return
	}
	lc, err := srv.LocalClient()
	if err != nil {
		fatal("LocalClient: %v", err)
	}
	st, err := lc.Status(ctx)
	if err != nil {
		fatal("Status: %v", err)
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		fatal("marshal status: %v", err)
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0600); err != nil {
		fatal("write status: %v", err)
	}
}

func waitRelay(ctx context.Context, srv *tsnet.Server, wantHost string, timeout time.Duration) []peerPath {
	deadline := time.Now().Add(timeout)
	for {
		paths := currentPaths(ctx, srv)
		for _, p := range paths {
			if wantHost != "" && p.Hostname != wantHost {
				continue
			}
			if p.Online && p.Relay != "" && p.CurAddr == "" {
				return paths
			}
		}
		if time.Now().After(deadline) {
			return paths
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func printPaths(paths []peerPath) {
	for _, p := range paths {
		fmt.Printf("status peer=%s online=%t relay=%q cur_addr=%q rx_bytes=%d tx_bytes=%d\n",
			p.Hostname, p.Online, p.Relay, p.CurAddr, p.RxBytes, p.TxBytes)
	}
}

func requireRelay(paths []peerPath, wantHost string) {
	for _, p := range paths {
		if wantHost != "" && p.Hostname != wantHost {
			continue
		}
		if p.Online && p.Relay != "" && p.CurAddr == "" {
			return
		}
	}
	printPaths(paths)
	fatal("peer %q is not on a DERP relay path (need online, relay set, cur_addr empty)", wantHost)
}

func runEchoServer(cfg config) {
	srv := startServer(cfg)
	defer srv.Close()
	reportMTU(cfg)
	ctx := context.Background()
	addr := net.JoinHostPort(selfIP4(srv), strconv.Itoa(cfg.port))
	pc, err := srv.ListenPacket("udp", addr)
	if err != nil {
		fatal("ListenPacket(%s): %v", addr, err)
	}
	defer pc.Close()
	fmt.Printf("ready %s\n", pc.LocalAddr().String())
	_ = os.Stdout.Sync()
	buf := make([]byte, 65535)
	received := 0
	idle := 0
	for received < cfg.count {
		readTimeout := 200 * time.Millisecond
		if received == 0 {
			readTimeout = 30 * time.Second
		}
		_ = pc.SetReadDeadline(time.Now().Add(readTimeout))
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if received == 0 {
					continue
				}
				if cfg.idleTimeout > 0 {
					idle++
					if idle*200 >= cfg.idleTimeout {
						break
					}
					continue
				}
			}
			fatal("echo-server read after %d packets: %v", received, err)
		}
		idle = 0
		if _, err := pc.WriteTo(buf[:n], from); err != nil {
			fatal("echo-server write: %v", err)
		}
		received++
	}
	paths := waitRelay(ctx, srv, cfg.peerHost, 10*time.Second)
	printPaths(paths)
	requireRelay(paths, cfg.peerHost)
	writeStatus(ctx, srv, cfg.statusOut)
	fmt.Printf("server received=%d\n", received)
	_ = os.Stdout.Sync()
}

func runEchoClient(cfg config) {
	srv := startServer(cfg)
	defer srv.Close()
	reportMTU(cfg)
	ctx := context.Background()
	paths := waitRelay(ctx, srv, cfg.peerHost, 90*time.Second)
	printPaths(paths)
	requireRelay(paths, cfg.peerHost)
	writeStatus(ctx, srv, cfg.statusOut)
	conn, err := srv.Dial(ctx, "udp", cfg.peer)
	if err != nil {
		fatal("Dial(%s): %v", cfg.peer, err)
	}
	defer conn.Close()
	payload := make([]byte, cfg.payload)
	buf := make([]byte, 65535)
	const warmupBase = uint64(1) << 40
	for i := 0; i < cfg.warmup; i++ {
		ok := false
		var lastErr error
		seq := warmupBase + uint64(i)
		binary.BigEndian.PutUint64(payload[:8], seq)
		for attempt := 0; attempt < 60 && !ok; attempt++ {
			if _, err := conn.Write(payload); err != nil {
				lastErr = err
				time.Sleep(250 * time.Millisecond)
				continue
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				_ = conn.SetReadDeadline(deadline)
				n, err := conn.Read(buf)
				if err != nil || n != cfg.payload {
					lastErr = err
					break
				}
				if binary.BigEndian.Uint64(buf[:8]) == seq {
					ok = true
					break
				}
			}
			if !ok {
				time.Sleep(250 * time.Millisecond)
			}
		}
		if !ok {
			fatal("warmup exchange %d failed after retries: %v", i, lastErr)
		}
	}
	var samples []int64
	failed := 0
	stale := 0
	loopStarted := time.Now()
	for i := 0; i < cfg.count; i++ {
		seq := uint64(i + 1)
		binary.BigEndian.PutUint64(payload[:8], seq)
		started := time.Now()
		if _, err := conn.Write(payload); err != nil {
			failed++
			continue
		}
		deadline := time.Now().Add(1500 * time.Millisecond)
		got := false
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			n, err := conn.Read(buf)
			if err != nil || n != cfg.payload {
				break
			}
			if binary.BigEndian.Uint64(buf[:8]) != seq {
				stale++
				continue
			}
			finished := time.Now()
			samples = append(samples, int64(finished.Sub(started)))
			got = true
			break
		}
		if !got {
			failed++
		}
		if cfg.intervalUS > 0 {
			time.Sleep(time.Millisecond)
		}
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	var minNS, p50NS, p95NS, maxNS, total int64
	meanUS := 0.0
	if len(samples) > 0 {
		minNS = samples[0]
		p50NS = samples[len(samples)/2]
		p95Index := len(samples) * 95 / 100
		if p95Index >= len(samples) {
			p95Index = len(samples) - 1
		}
		p95NS = samples[p95Index]
		maxNS = samples[len(samples)-1]
		for _, s := range samples {
			total += s
		}
		meanUS = (float64(total) / float64(len(samples))) / 1000.0
	}
	us := func(ns int64) string {
		return fmt.Sprintf("%d.%d", ns/1000, (ns%1000)/100)
	}
	fmt.Printf("client sent=%d received=%d failed=%d bytes_tx=%d rtt_us_min=%s rtt_us_p50=%s rtt_us_p95=%s rtt_us_max=%s rtt_us_mean=%.3f\n",
		cfg.count, len(samples), failed, cfg.count*cfg.payload, us(minNS), us(p50NS), us(p95NS), us(maxNS), meanUS)
	parts := make([]string, len(samples))
	for i, s := range samples {
		parts[i] = strconv.FormatInt(s, 10)
	}
	fmt.Printf("samples_ns=%s\n", strings.Join(parts, ","))
	var sampleSum int64
	for _, s := range samples {
		sampleSum += s
	}
	fmt.Printf("client-meta: stale_echoes=%d wall_ms=%d samples_sum_ms=%.3f\n",
		stale, time.Since(loopStarted).Milliseconds(), float64(sampleSum)/1e6)
	_ = os.Stdout.Sync()
	if len(samples) == 0 {
		os.Exit(1)
	}
	// Keep the node online briefly so the peer can observe the DERP path in status.
	time.Sleep(4 * time.Second)
}

func runSink(cfg config) {
	srv := startServer(cfg)
	defer srv.Close()
	reportMTU(cfg)
	ctx := context.Background()
	addr := net.JoinHostPort(selfIP4(srv), strconv.Itoa(cfg.port))
	pc, err := srv.ListenPacket("udp", addr)
	if err != nil {
		fatal("ListenPacket(%s): %v", addr, err)
	}
	defer pc.Close()
	fmt.Printf("ready %s\n", pc.LocalAddr().String())
	_ = os.Stdout.Sync()
	buf := make([]byte, 65535)
	received := 0
	bytesTotal := 0
	idle := 0
	var firstNS, lastNS int64
	for received < cfg.count && idle < 25 {
		_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				idle++
				continue
			}
			fatal("sink read: %v", err)
		}
		now := time.Now().UnixNano()
		if received == 0 {
			firstNS = now
		}
		lastNS = now
		received++
		bytesTotal += n
		idle = 0
	}
	var elapsedNS int64
	if received > 0 {
		elapsedNS = lastNS - firstNS
	}
	mbps := 0.0
	if elapsedNS > 0 {
		mbps = float64(bytesTotal) * 8.0 * 1000.0 / float64(elapsedNS)
	}
	paths := currentPaths(ctx, srv)
	printPaths(paths)
	writeStatus(ctx, srv, cfg.statusOut)
	fmt.Printf("sink received=%d requested=%d bytes=%d elapsed_ms=%d mbps=%v\n",
		received, cfg.count, bytesTotal, elapsedNS/1000000, mbps)
	_ = os.Stdout.Sync()
}

func runBlast(cfg config) {
	srv := startServer(cfg)
	defer srv.Close()
	reportMTU(cfg)
	ctx := context.Background()
	paths := waitRelay(ctx, srv, cfg.peerHost, 30*time.Second)
	printPaths(paths)
	requireRelay(paths, cfg.peerHost)
	writeStatus(ctx, srv, cfg.statusOut)
	conn, err := srv.Dial(ctx, "udp", cfg.peer)
	if err != nil {
		fatal("Dial(%s): %v", cfg.peer, err)
	}
	defer conn.Close()
	payload := make([]byte, cfg.payload)
	fmt.Printf("ready blast\n")
	_ = os.Stdout.Sync()
	started := time.Now()
	sent := 0
	for i := 0; i < cfg.count; i++ {
		if _, err := conn.Write(payload); err != nil {
			fatal("blast write %d: %v", i, err)
		}
		sent++
		if cfg.blastBatch > 0 && cfg.blastSpacingUS > 0 && sent%cfg.blastBatch == 0 {
			time.Sleep(time.Duration(cfg.blastSpacingUS) * time.Microsecond)
		}
	}
	finished := time.Now()
	elapsedNS := int64(finished.Sub(started))
	mbps := float64(sent) * float64(cfg.payload) * 8.0 * 1000.0 / float64(elapsedNS)
	fmt.Printf("blast sent=%d bytes=%d elapsed_ms=%d offered_mbps=%v batch=%d spacing_us=%d\n",
		sent, sent*cfg.payload, elapsedNS/1000000, mbps, cfg.blastBatch, cfg.blastSpacingUS)
	_ = os.Stdout.Sync()
}

func main() {
	var cfg config
	flag.StringVar(&cfg.mode, "mode", "", "echo-server|echo-client|sink|blast")
	flag.StringVar(&cfg.dir, "dir", "", "tsnet state directory")
	flag.StringVar(&cfg.hostname, "hostname", "", "tailnet hostname")
	flag.StringVar(&cfg.controlURL, "control-url", "", "control server URL")
	flag.StringVar(&cfg.authKey, "authkey", "", "preauth key")
	flag.IntVar(&cfg.port, "port", 9900, "UDP listen port")
	flag.StringVar(&cfg.peer, "peer", "", "peer tailnet ip:port")
	flag.StringVar(&cfg.peerHost, "peer-host", "", "peer tailnet hostname for relay-path verification")
	flag.IntVar(&cfg.payload, "payload-bytes", 64, "payload size")
	flag.IntVar(&cfg.count, "count", 500, "sample or packet count")
	flag.IntVar(&cfg.intervalUS, "interval-us", 1000, "inter-sample spacing in microseconds")
	flag.IntVar(&cfg.warmup, "warmup", 0, "pre-timing echo exchanges")
	flag.IntVar(&cfg.idleTimeout, "idle-timeout-ms", 0, "echo-server exit after this many idle ms")
	flag.StringVar(&cfg.statusOut, "status-out", "", "write full status JSON here")
	flag.DurationVar(&cfg.connectWait, "connect-wait", 90*time.Second, "tsnet login timeout")
	flag.IntVar(&cfg.mtu, "mtu", 0, "userspace netstack MTU through TS_DEBUG_MTU; 0 keeps the Tailscale default")
	flag.IntVar(&cfg.blastBatch, "blast-batch", 20, "blast pacing batch in packets; 0 disables pacing")
	flag.IntVar(&cfg.blastSpacingUS, "blast-spacing-us", 1000, "blast pacing sleep after each batch in microseconds")
	flag.Parse()
	if cfg.mode == "" || cfg.dir == "" || cfg.hostname == "" || cfg.controlURL == "" {
		fatal("missing required --mode/--dir/--hostname/--control-url")
	}
	if cfg.mtu < 0 {
		fatal("--mtu must not be negative")
	}
	if cfg.mtu > 0 {
		os.Setenv("TS_DEBUG_MTU", strconv.Itoa(cfg.mtu))
	}
	if cfg.blastBatch < 0 || cfg.blastSpacingUS < 0 {
		fatal("--blast-batch and --blast-spacing-us must not be negative")
	}
	log.SetOutput(os.Stderr)
	switch cfg.mode {
	case "echo-server":
		runEchoServer(cfg)
	case "echo-client":
		runEchoClient(cfg)
	case "sink":
		runSink(cfg)
	case "blast":
		runBlast(cfg)
	default:
		fatal("unknown mode %q", cfg.mode)
	}
}
