package l4

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ctunnel/internal/testport"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var freePort = testport.Pool(20000)

// services starts a TCP echo and a UDP echo on one port of the loopback and
// returns that port.
func services(t *testing.T) int {
	t.Helper()
	return servicesOn(t, "127.0.0.1")
}

func servicesOn(t *testing.T, host string) int {
	t.Helper()
	return echoOn(t, host, 0)
}

func echoOn(t *testing.T, host string, readBuffer int) int {
	t.Helper()
	port := freePort(t)
	tl, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	ul, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tl.Close(); ul.Close() })
	if readBuffer > 0 {
		if err := ul.SetReadBuffer(readBuffer); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, a, err := ul.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = ul.WriteTo(buf[:n], a)
		}
	}()
	return port
}

// tunnel starts both ends of transport and returns the Iran-side forwarded port.
func tunnel(t *testing.T, transport, kharejToken string, target int) (int, *Stats) {
	t.Helper()
	return tunnelWithUDPBackend(t, transport, kharejToken, target, false)
}

func tunnelWithUDPBackend(t *testing.T, transport, kharejToken string, target int, ipv6 bool) (int, *Stats) {
	t.Helper()
	tunPort, fwd := freePort(t), freePort(t)
	for fwd == tunPort {
		fwd = freePort(t)
	}
	iran := Config{Role: "iran", Transport: transport, Port: tunPort, Token: testToken,
		Forwards: []Forward{{Listen: fwd, Target: target}}, Logf: t.Logf}
	kharej := Config{Role: "kharej", Transport: transport, Port: tunPort, RemoteIP: "127.0.0.1",
		UDPBackendIPv6: ipv6, Token: kharejToken, Pool: 4, Conns: 2, Logf: t.Logf}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	serverDone := make(chan struct{})
	st := &Stats{}
	iran.Logf = func(format string, args ...any) {
		t.Logf(format, args...)
		if strings.Contains(format, "listening on") {
			close(ready)
		}
	}
	go func() {
		defer close(serverDone)
		if err := Run(ctx, iran, st); err != nil {
			t.Errorf("Iran engine: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); <-serverDone })
	select {
	case <-ready:
	case <-serverDone:
		t.Fatal("Iran engine stopped before binding its forwarded ports")
	case <-time.After(15 * time.Second):
		t.Fatal("Iran engine did not bind its forwarded ports")
	}
	clientDone := make(chan struct{})
	go func() { defer close(clientDone); _ = Run(ctx, kharej, nil) }()
	t.Cleanup(func() { cancel(); <-clientDone })
	if kharejToken == iran.Token {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		timeout := time.NewTimer(2 * handshakeTimeout)
		defer timeout.Stop()
		for st.Links.Load() == 0 {
			select {
			case <-tick.C:
			case <-clientDone:
				t.Fatal("client stopped before peer authentication")
			case <-timeout.C:
				t.Fatal("no authenticated carrier became available")
			}
		}
	}
	return fwd, st
}

// roundTrip sends size random bytes through port and reads them back. With
// halfClose the client then half-closes and expects the echo to end too.
func roundTrip(t *testing.T, port int, size int, halfClose bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// This checks exact byte delivery, including on a busy race build.
	// A slow stream making progress has a different failure mode from a stall.
	const idle = 20 * time.Second
	end := time.Now().Add(time.Minute)
	_ = c.SetWriteDeadline(end)
	data := make([]byte, size)
	rand.Read(data)
	go func() { _, _ = c.Write(data) }()
	got := make([]byte, size)
	for received := 0; received < len(got); {
		deadline := time.Now().Add(idle)
		if end.Before(deadline) {
			deadline = end
		}
		_ = c.SetReadDeadline(deadline)
		n, err := c.Read(got[received:])
		received += n
		if err != nil && received < len(got) {
			t.Fatalf("TCP echo after %d/%d bytes: %v", received, len(got), err)
		}
	}
	if !bytes.Equal(got, data) {
		t.Fatal("TCP echo changed the data")
	}
	if halfClose {
		_ = c.(*net.TCPConn).CloseWrite()
		if n, err := c.Read(got[:1]); n != 0 || err != io.EOF {
			t.Fatalf("after half-close: %d bytes, %v", n, err)
		}
	}
}

func udpTrip(t *testing.T, port int) {
	t.Helper()
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 2048)
	for i := 0; i < 20; i++ {
		msg := make([]byte, 1200)
		rand.Read(msg)
		_, _ = c.Write(msg)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, err := c.Read(buf)
		if err == nil && bytes.Equal(buf[:n], msg) {
			return
		}
	}
	t.Fatal("no UDP echo through the tunnel")
}

func TestTransportsCarryTCPAndUDP(t *testing.T) {
	for _, tr := range []string{"tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "udp", "udpmux", "game-kcp"} {
		t.Run(tr, func(t *testing.T) {
			target := services(t)
			fwd, st := tunnel(t, tr, testToken, target)
			roundTrip(t, fwd, 3<<20, !Mux(tr))
			for i := 0; i < 20; i++ {
				roundTrip(t, fwd, 1000, !Mux(tr))
			}
			udpTrip(t, fwd)
			if st.Down.Load() < 3<<20 || st.Up.Load() < 3<<20 {
				t.Fatalf("stats not counted: up %d down %d", st.Up.Load(), st.Down.Load())
			}
		})
	}
}

func TestWrongTokenCarriesNothing(t *testing.T) {
	target := services(t)
	other := strings.Repeat("f", 64)
	fwd, _ := tunnel(t, "tcpmux", other, target)
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = c.Write([]byte("hello"))
	_ = c.(*net.TCPConn).CloseWrite()
	got, _ := io.ReadAll(c)
	if len(got) != 0 {
		t.Fatalf("a Kharej server with the wrong token carried %q", got)
	}
}

func TestParseForwards(t *testing.T) {
	f, err := ParseForwards([]string{"443", "2053=8443"})
	if err != nil || len(f) != 2 || f[0] != (Forward{443, 443}) || f[1] != (Forward{2053, 8443}) {
		t.Fatalf("got %v %v", f, err)
	}
	if _, err := ParseForwards([]string{"0"}); err == nil {
		t.Fatal("port 0 accepted")
	}
}

// A flood of connections that never finish the handshake is shed past the
// per-source cap instead of holding a socket and a goroutine each, and the
// tunnel works again once the flood stops.
func TestUnfinishedHandshakesAreBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunPort := freePort(t)
	go func() {
		_ = Run(ctx, Config{Role: "iran", Transport: "tcp", Port: tunPort, Token: testToken,
			Forwards: []Forward{{Listen: freePort(t), Target: 1}}, Logf: t.Logf}, nil)
	}()
	time.Sleep(200 * time.Millisecond)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(tunPort))
	var idle []net.Conn
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	for i := 0; i < maxPendingPerIP; i++ {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	time.Sleep(300 * time.Millisecond)
	extra, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := extra.Read(make([]byte, 1)); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("connection past the cap was held: err %v after %v", err, time.Since(start))
	}
	for _, c := range idle {
		c.Close()
	}
	idle = nil
	time.Sleep(1500 * time.Millisecond) // failed handshakes keep their slot for a second
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := clientHandshake(c, testToken, [runIDLen]byte{}); err != nil {
		t.Fatalf("handshake after the flood: %v", err)
	}
}

func TestDirectModeL4CarriesTCPAndUDP(t *testing.T) {
	for _, tr := range []string{"tcp", "tcpmux", "ws", "udpmux"} {
		t.Run("direct-"+tr, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			defer func() {
				cancel()
				wg.Wait()
			}()
			target := services(t)
			tunPort, fwd := freePort(t), freePort(t)
			st := &Stats{}
			khReady := make(chan struct{}, 1)
			irReady := make(chan struct{}, 1)
			kharej := Config{
				Role: "kharej", Transport: tr, Direct: true, Port: tunPort,
				Token: testToken, Logf: t.Logf,
				OnReady: func() {
					select {
					case khReady <- struct{}{}:
					default:
					}
				},
			}
			iran := Config{
				Role: "iran", Transport: tr, Direct: true, Port: tunPort, RemoteIP: "127.0.0.1",
				Token: testToken, Pool: 4, Conns: 2,
				Forwards: []Forward{{Listen: fwd, Target: target}}, Logf: t.Logf,
				OnReady: func() {
					select {
					case irReady <- struct{}{}:
					default:
					}
				},
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = Run(ctx, kharej, nil)
			}()
			select {
			case <-khReady:
			case <-time.After(5 * time.Second):
				t.Fatal("kharej direct listener did not become ready")
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = Run(ctx, iran, st)
			}()
			select {
			case <-irReady:
			case <-time.After(5 * time.Second):
				t.Fatal("iran direct forwarder did not become ready")
			}
			deadline := time.Now().Add(5 * time.Second)
			for st.Links.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
			}
			roundTrip(t, fwd, 1<<20, !Mux(tr))
			udpTrip(t, fwd)
		})
	}
}

func TestAdmissionCounts(t *testing.T) {
	var a admission
	for i := 0; i < maxPendingPerIP; i++ {
		if !a.take("192.0.2.1") {
			t.Fatalf("slot %d refused", i)
		}
	}
	if a.take("192.0.2.1") {
		t.Fatal("past the per-source cap")
	}
	if !a.take("192.0.2.2") {
		t.Fatal("another source refused")
	}
	a.release("192.0.2.1")
	if !a.take("192.0.2.1") {
		t.Fatal("released slot not reusable")
	}
	for i := 0; i < maxPendingPerIP; i++ {
		a.release("192.0.2.1")
	}
	a.release("192.0.2.2")
	if a.total != 0 || len(a.perIP) != 0 {
		t.Fatalf("leak: total %d, sources %d", a.total, len(a.perIP))
	}
}

func TestProfileTuningScalingAndCrossTierInterop(t *testing.T) {
	eco := profileTuning("eco")
	turbo := profileTuning("turbo")
	hyper := profileTuning("hyper")
	if !(eco.pool < turbo.pool && turbo.pool < hyper.pool) {
		t.Fatalf("pool must scale eco < turbo < hyper: %d / %d / %d", eco.pool, turbo.pool, hyper.pool)
	}
	if !(eco.conns < turbo.conns && turbo.conns < hyper.conns) {
		t.Fatalf("conns must scale eco < turbo < hyper: %d / %d / %d", eco.conns, turbo.conns, hyper.conns)
	}
	if !(eco.smuxRecvBuf < turbo.smuxRecvBuf && turbo.smuxRecvBuf < hyper.smuxRecvBuf) {
		t.Fatalf("smux buffers must scale eco < turbo < hyper")
	}
	if !(eco.kcpWindow < turbo.kcpWindow && turbo.kcpWindow < hyper.kcpWindow) {
		t.Fatalf("KCP window must scale eco < turbo < hyper")
	}
	if eco.busyPoll || turbo.busyPoll || !hyper.busyPoll {
		t.Fatalf("busyPoll must only be enabled on hyper")
	}

	// Cross-tier interop: Iran on ECO talking to Kharej on HYPER must pass traffic cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target := services(t)
	tunPort, fwd := freePort(t), freePort(t)
	st := &Stats{}
	iran := Config{
		Role: "iran", Transport: "tcpmux", Port: tunPort, Token: testToken, Profile: "eco",
		Forwards: []Forward{{Listen: fwd, Target: target}}, Logf: t.Logf,
	}
	kharej := Config{
		Role: "kharej", Transport: "tcpmux", Port: tunPort, RemoteIP: "127.0.0.1", Token: testToken, Profile: "hyper",
		Logf: t.Logf,
	}
	go func() { _ = Run(ctx, iran, st) }()
	time.Sleep(150 * time.Millisecond)
	go func() { _ = Run(ctx, kharej, nil) }()
	time.Sleep(250 * time.Millisecond)
	roundTrip(t, fwd, 256<<10, false)
}

func TestUDPForwardRecoversWhileTCPConnectionStaysOpen(t *testing.T) {
	target, tunPort, fwd := services(t), freePort(t), freePort(t)
	busy, err := net.ListenUDP("udp", &net.UDPAddr{Port: fwd})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ctx, cancel := context.WithCancel(context.Background())
	iran := Config{Role: "iran", Transport: "tcpmux", Port: tunPort, Token: testToken,
		Forwards: []Forward{{Listen: fwd, Target: target}}}
	kharej := Config{Role: "kharej", Transport: "tcpmux", Port: tunPort, RemoteIP: "127.0.0.1", Token: testToken}
	stats := &Stats{}
	stopIran, stopKharej := make(chan struct{}), make(chan struct{})
	go func() { defer close(stopIran); _ = Run(ctx, iran, stats) }()
	go func() { defer close(stopKharej); _ = Run(ctx, kharej, nil) }()
	t.Cleanup(func() { cancel(); <-stopIran; <-stopKharej })
	for deadline := time.Now().Add(7 * time.Second); stats.Links.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("tunnel did not connect")
		}
		time.Sleep(20 * time.Millisecond)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd))
	tcp, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	echo := func(c net.Conn, msg string) error {
		if _, err := io.WriteString(c, msg); err != nil {
			return err
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != msg {
			return fmt.Errorf("echo = %q, want %q", buf, msg)
		}
		return nil
	}
	_ = tcp.SetDeadline(time.Now().Add(15 * time.Second))
	if err := echo(tcp, "before"); err != nil {
		t.Fatal(err)
	}
	if err := busy.Close(); err != nil {
		t.Fatal(err)
	}
	udp, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for deadline := time.Now().Add(forwardRetryEvery + 2*time.Second); ; {
		_ = udp.SetDeadline(time.Now().Add(200 * time.Millisecond))
		if err := echo(udp, "recovered"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("UDP forwarding did not recover after port was released")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := echo(tcp, "after"); err != nil {
		t.Fatalf("existing TCP flow: %v", err)
	}
}

func TestPeerVerificationNeedsRecentTrafficAndLiveSession(t *testing.T) {
	c := client{st: &Stats{}}
	now := time.Now()
	c.st.Links.Store(2)
	if c.recentPeer(now) {
		t.Fatal("link count alone verified the peer")
	}
	c.lastPeer.Store(now.UnixNano())
	if !c.recentPeer(now.Add(time.Second)) {
		t.Fatal("fresh handshake ignored")
	}
	if c.recentPeer(now.Add(time.Minute)) {
		t.Fatal("silent peer remained verified")
	}
	c.st.Links.Store(0)
	if c.recentPeer(now) {
		t.Fatal("closed session still verified")
	}
}

func TestLoopbackIPv6Backend(t *testing.T) {
	port := servicesOn(t, "::1")
	forward, _ := tunnelWithUDPBackend(t, "tcpmux", testToken, port, true)
	roundTrip(t, forward, 1024, false)
	udpTrip(t, forward)

	// A second application on the same UDP port must not receive the payload.
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	udpTrip(t, forward)
	other.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := other.ReadFromUDP(make([]byte, 2048)); err == nil {
		t.Fatal("IPv4 backend received a duplicate datagram")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
}

func TestPooledUDPKeyMatchesExistingPeers(t *testing.T) {
	cfg := Config{Transport: "udp", Role: "kharej", RemoteIP: "127.0.0.1", Port: 443, Token: testToken}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", cfg.udpDialKey); got != "0a7903e343540c0011c045c3eb45ea24c81c1bcdebf1a20383174a0d1205e84f" {
		t.Fatal("pooled UDP key differs from the existing wire key")
	}
	sender, err := cfg.dialKCPBlock()
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := kcpBlock(testToken)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte{0x63}, 128)
	ciphertext, decoded := make([]byte, len(plain)), make([]byte, len(plain))
	sender.Encrypt(ciphertext, plain)
	receiver.Decrypt(decoded, ciphertext)
	if !bytes.Equal(plain, decoded) {
		t.Fatal("existing peer could not decrypt pooled UDP payload")
	}
}

func TestLegacyPersistedProfilesInheritTightenedSmuxCaps(t *testing.T) {
	cases := []struct {
		profile      string
		wantRecvBuf  int
		wantStreamBf int
	}{
		{"", 8 << 20, 2 << 20},
		{"eco", 8 << 20, 2 << 20},
		{"turbo", 24 << 20, 6 << 20},
		{"hyper", 48 << 20, 12 << 20},
	}
	for _, tc := range cases {
		cfg := smuxConfigFor(tc.profile)
		if cfg.MaxReceiveBuffer != tc.wantRecvBuf || cfg.MaxStreamBuffer != tc.wantStreamBf {
			t.Fatalf("profile %q: got recv=%d stream=%d, want recv=%d stream=%d",
				tc.profile, cfg.MaxReceiveBuffer, cfg.MaxStreamBuffer, tc.wantRecvBuf, tc.wantStreamBf)
		}
	}
}

func TestGameKCPForwardAndReconnect(t *testing.T) {
	target := services(t)
	tunPort, fwd := freePort(t), freePort(t)
	for fwd == tunPort {
		fwd = freePort(t)
	}

	sctx, stopServer := context.WithCancel(context.Background())
	ready := make(chan struct{})
	adopted := make(chan struct{}, 1)
	st := &Stats{}
	iran := Config{
		Role:      "iran",
		Transport: "game-kcp",
		Port:      tunPort,
		Token:     testToken,
		Profile:   "eco",
		Forwards:  []Forward{{Listen: fwd, Target: target}},
		OnReady:   func() { close(ready) },
		Logf: func(format string, args ...any) {
			if strings.Contains(format, "dropped") {
				select {
				case adopted <- struct{}{}:
				default:
				}
			}
		},
	}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		if err := Run(sctx, iran, st); err != nil {
			t.Errorf("iran game-kcp: %v", err)
		}
	}()
	t.Cleanup(func() { stopServer(); <-serverDone })
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("iran game-kcp did not become ready")
	}

	startClient := func() (context.CancelFunc, <-chan struct{}) {
		cctx, stopClient := context.WithCancel(context.Background())
		done := make(chan struct{})
		kharej := Config{
			Role:      "kharej",
			Transport: "game-kcp",
			Port:      tunPort,
			RemoteIP:  "127.0.0.1",
			Token:     testToken,
			Profile:   "eco",
			Conns:     1,
		}
		go func() { defer close(done); _ = Run(cctx, kharej, nil) }()
		deadline := time.Now().Add(10 * time.Second)
		for st.Links.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
		if st.Links.Load() == 0 {
			stopClient()
			<-done
			t.Fatal("game-kcp client did not connect")
		}
		return stopClient, done
	}

	stop1, done1 := startClient()
	roundTrip(t, fwd, 256<<10, false)
	udpTrip(t, fwd)
	// Capture baseline after kcp-go starts its one-time global sendWorker pool.
	baseG := runtime.NumGoroutine()
	stop1()
	<-done1

	// Reconnecting with a fresh client runID causes server.adopt to close the
	// stale KCP/smux session immediately (raw UDP KCP has no transport FIN).
	stop2, done2 := startClient()
	select {
	case <-adopted:
	case <-time.After(10 * time.Second):
		t.Fatal("server did not adopt reconnected game-kcp client and drop stale session")
	}
	dropDeadline := time.Now().Add(5 * time.Second)
	for st.Links.Load() != 1 && time.Now().Before(dropDeadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if st.Links.Load() != 1 {
		t.Fatalf("expected Links to settle at 1 after reconnect, got %d", st.Links.Load())
	}
	roundTrip(t, fwd, 256<<10, false)
	udpTrip(t, fwd)
	stop2()
	<-done2

	stopServer()
	<-serverDone
	if st.Links.Load() != 0 {
		t.Fatalf("expected Links to drop to 0 after server stop, got %d", st.Links.Load())
	}

	leakDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(leakDeadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseG {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after game-kcp reconnect/teardown: base=%d after=%d", baseG, runtime.NumGoroutine())
}
