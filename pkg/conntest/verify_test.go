package conntest

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctunnel/internal/testport"
	"ctunnel/pkg/catalog"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/speedtest"
	"ctunnel/pkg/streamtls"
)

func TestVerifyAllProtocolsTruePositive(t *testing.T) {
	methods := []string{
		catalog.MethodAtlas,
		catalog.MethodHelios,
		catalog.MethodFakeTCP,
		"ws", "wsmux", "wss", "wssmux",
		"tcp", "tcpmux", "udp",
		"quicgram", // alias for quic-datagram
		"game-udp", "game-fec", "game-dup",
		"stealth-tcp", "stealth-ws", "game-kcp",
	}
	base := runtime.NumGoroutine()
	dir := t.TempDir()
	token := catalog.GenerateToken()

	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			idPath := streamtls.IdentityPath(filepath.Join(dir, method))
			vs, err := StartVerifyServer(ctx, "127.0.0.1", method, token, idPath)
			if err != nil {
				t.Fatalf("StartVerifyServer(%s): %v", method, err)
			}
			defer vs.Close()

			wantUDP := method == catalog.MethodAtlas || method == "quicgram" || method == catalog.MethodFakeTCP || method == "game-kcp"
			udpAddr := ""
			if wantUDP {
				udpAddr = vs.UDPAddr
			}
			vr := VerifyEndpoint(ctx, VerifySpec{
				Method:      method,
				Host:        vs.Host,
				Port:        vs.Port,
				Token:       token,
				StreamPin:   vs.Pin,
				EchoAddr:    vs.EchoAddr,
				EchoUDPAddr: udpAddr,
				EchoCount:   4,
				EchoBytes:   256,
				Timeout:     10 * time.Second,
			})
			if !vr.OK || !vr.Connected || vr.Stage != "ok" || vr.BytesVerified < 4*256 || vr.EchoOK != 4 || vr.RTTms <= 0 {
				t.Fatalf("expected true positive for %s, got %+v", method, vr)
			}
			if wantUDP && !vr.UDPVerified {
				t.Fatalf("expected UDP echo verification for %s, got %+v", method, vr)
			}
			t.Logf("%s OK: rtt=%.2fms jitter=%.2fms bytes=%d udp=%v", vr.Method, vr.RTTms, vr.JitterMs, vr.BytesVerified, vr.UDPVerified)
		})
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= base+6 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("note: goroutines baseline=%d after=%d", base, runtime.NumGoroutine())
}

var verifyClosedPort = testport.Pool(15000)

func TestVerifyZeroFalsePositives(t *testing.T) {
	token := catalog.GenerateToken()
	wrongToken := strings.Repeat("f", 64)
	if wrongToken == token {
		wrongToken = strings.Repeat("e", 64)
	}

	t.Run("PlainHTTPNginxImpostor", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2\r\n\r\nOK")
				}(c)
			}
		}()
		port := ln.Addr().(*net.TCPAddr).Port
		for _, method := range []string{"tcp", "ws", "wss", catalog.MethodAtlas, catalog.MethodHelios} {
			pin := ""
			if method == catalog.MethodAtlas || method == catalog.MethodHelios {
				pin = strings.Repeat("a", 64)
			}
			vr := VerifyEndpoint(context.Background(), VerifySpec{
				Method:    method,
				Host:      "127.0.0.1",
				Port:      port,
				Token:     token,
				StreamPin: pin,
				EchoAddr:  "127.0.0.1:1",
				Timeout:   2 * time.Second,
			})
			if vr.OK || vr.Connected || vr.Stage == "" || vr.Stage == "ok" || vr.Reason == "" {
				t.Fatalf("FALSE POSITIVE against nginx mock for %s: %+v", method, vr)
			}
			t.Logf("nginx/%s rejected at stage=%s: %s", method, vr.Stage, vr.Reason)
		}

		// Also verify speedtest.Run never recommends "gre / ipip" on a plain open TCP port!
		sr := speedtest.Run(context.Background(), ln.Addr().String(), 2)
		if sr.Recommended != "-" || sr.SpeedError == "" {
			t.Fatalf("FALSE POSITIVE in speedtest.Run against nginx mock: %+v", sr)
		}
	})

	t.Run("WrongToken", func(t *testing.T) {
		dir := t.TempDir()
		for _, method := range []string{catalog.MethodAtlas, catalog.MethodHelios, catalog.MethodFakeTCP, "ws", "wss", "quic-datagram", "game-kcp", "game-udp", "game-fec", "game-dup"} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			vs, err := StartVerifyServer(ctx, "127.0.0.1", method, token, streamtls.IdentityPath(filepath.Join(dir, method)))
			if err != nil {
				cancel()
				t.Fatalf("start %s: %v", method, err)
			}
			vr := VerifyEndpoint(ctx, VerifySpec{
				Method:    method,
				Host:      vs.Host,
				Port:      vs.Port,
				Token:     wrongToken,
				StreamPin: vs.Pin,
				EchoAddr:  vs.EchoAddr,
				Timeout:   1500 * time.Millisecond,
			})
			vs.Close()
			cancel()
			if vr.OK || vr.Connected || vr.Stage == "" || vr.Stage == "ok" {
				t.Fatalf("FALSE POSITIVE with wrong token for %s: %+v", method, vr)
			}
			t.Logf("wrong-token/%s rejected at stage=%s: %s", method, vr.Stage, vr.Reason)
		}
	})

	t.Run("WrongTLSPin", func(t *testing.T) {
		dir := t.TempDir()
		badPin := strings.Repeat("b", 64)
		for _, method := range []string{catalog.MethodAtlas, catalog.MethodHelios, "quic-datagram"} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			vs, err := StartVerifyServer(ctx, "127.0.0.1", method, token, streamtls.IdentityPath(filepath.Join(dir, method)))
			if err != nil {
				cancel()
				t.Fatalf("start %s: %v", method, err)
			}
			vr := VerifyEndpoint(ctx, VerifySpec{
				Method:    method,
				Host:      vs.Host,
				Port:      vs.Port,
				Token:     token,
				StreamPin: badPin,
				EchoAddr:  vs.EchoAddr,
				Timeout:   2 * time.Second,
			})
			vs.Close()
			cancel()
			if vr.OK || vr.Connected || vr.Stage != "tls" {
				t.Fatalf("expected tls rejection for %s, got %+v", method, vr)
			}
		}
	})

	t.Run("ProtocolMismatch", func(t *testing.T) {
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		vs, err := StartVerifyServer(ctx, "127.0.0.1", catalog.MethodHelios, token, streamtls.IdentityPath(filepath.Join(dir, "helios")))
		if err != nil {
			t.Fatal(err)
		}
		defer vs.Close()
		vr := VerifyEndpoint(ctx, VerifySpec{
			Method:    catalog.MethodAtlas,
			Host:      vs.Host,
			Port:      vs.Port,
			Token:     token,
			StreamPin: vs.Pin,
			EchoAddr:  vs.EchoAddr,
			Timeout:   2 * time.Second,
		})
		if vr.OK || vr.Connected || vr.Stage == "ok" {
			t.Fatalf("FALSE POSITIVE dialing atlas against helios: %+v", vr)
		}
	})

	t.Run("ClosedPort", func(t *testing.T) {
		port := verifyClosedPort(t)
		vr := VerifyEndpoint(context.Background(), VerifySpec{
			Method:   "ws",
			Host:     "127.0.0.1",
			Port:     port,
			Token:    token,
			EchoAddr: "127.0.0.1:1",
			Timeout:  2 * time.Second,
		})
		if vr.OK || vr.Connected || vr.Stage != "dial" {
			t.Fatalf("expected dial failure on closed port, got %+v", vr)
		}
	})

	t.Run("GameKCPClosedPortAndNonKCPListener", func(t *testing.T) {
		closedPort := verifyClosedPort(t)
		vr := VerifyEndpoint(context.Background(), VerifySpec{
			Method:   "game-kcp",
			Host:     "127.0.0.1",
			Port:     closedPort,
			Token:    token,
			EchoAddr: "127.0.0.1:1",
			Timeout:  1500 * time.Millisecond,
		})
		if vr.OK || vr.Connected || vr.Stage == "" || vr.Stage == "ok" || vr.Reason == "" {
			t.Fatalf("FALSE POSITIVE for game-kcp on closed/wrong port: %+v", vr)
		}
		t.Logf("game-kcp closed port rejected at stage=%s: %s", vr.Stage, vr.Reason)

		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, err := udp.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, _ = udp.WriteToUDP(buf[:n], addr)
			}
		}()
		vr = VerifyEndpoint(context.Background(), VerifySpec{
			Method:   "game-kcp",
			Host:     "127.0.0.1",
			Port:     udp.LocalAddr().(*net.UDPAddr).Port,
			Token:    token,
			EchoAddr: "127.0.0.1:1",
			Timeout:  1500 * time.Millisecond,
		})
		if vr.OK || vr.Connected || vr.Stage == "" || vr.Stage == "ok" || vr.Reason == "" {
			t.Fatalf("FALSE POSITIVE for game-kcp against non-KCP UDP echo listener: %+v", vr)
		}
		t.Logf("game-kcp non-KCP UDP listener rejected at stage=%s: %s", vr.Stage, vr.Reason)
	})

	t.Run("HalfOpenBlackholeDropsPayload", func(t *testing.T) {
		// Real L4 tunnel handshakes and authenticates, but backend accepts TCP and drops all payload!
		blackhole, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer blackhole.Close()
		go func() {
			for {
				c, err := blackhole.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _ = io.Copy(io.Discard, c)
				}(c)
			}
		}()
		targetPort := blackhole.Addr().(*net.TCPAddr).Port
		fwdPort, err := freeForwardPort()
		if err != nil {
			t.Fatal(err)
		}
		tunPort := FreeL4Port()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ready := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = l4.Run(ctx, l4.Config{
				Role:      "iran",
				Transport: "ws",
				Port:      tunPort,
				Token:     token,
				Forwards:  []l4.Forward{{Listen: fwdPort, Target: targetPort}},
				OnReady:   func() { close(ready) },
			}, &l4.Stats{})
		}()
		<-ready

		vr := VerifyEndpoint(ctx, VerifySpec{
			Method:    "ws",
			Host:      "127.0.0.1",
			Port:      tunPort,
			Token:     token,
			EchoAddr:  net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdPort)),
			EchoCount: 3,
			Timeout:   4 * time.Second,
		})
		cancel()
		<-done
		if vr.OK || vr.Connected || vr.Stage != "roundtrip" {
			t.Fatalf("FALSE POSITIVE on half-open blackhole: %+v", vr)
		}
	})

	t.Run("CorruptedEchoPayloadDetected", func(t *testing.T) {
		corrupt, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer corrupt.Close()
		go func() {
			for {
				c, err := corrupt.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					hdr := make([]byte, len("CT-ECHO/01\n"))
					if _, err := io.ReadFull(c, hdr); err != nil {
						return
					}
					buf := make([]byte, 256)
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						buf[0] ^= 0xff // flip a byte!
						_, _ = c.Write(buf[:n])
					}
				}(c)
			}
		}()
		targetPort := corrupt.Addr().(*net.TCPAddr).Port
		fwdPort, err := freeForwardPort()
		if err != nil {
			t.Fatal(err)
		}
		tunPort := FreeL4Port()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ready := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = l4.Run(ctx, l4.Config{
				Role:      "iran",
				Transport: "tcp",
				Port:      tunPort,
				Token:     token,
				Forwards:  []l4.Forward{{Listen: fwdPort, Target: targetPort}},
				OnReady:   func() { close(ready) },
			}, &l4.Stats{})
		}()
		<-ready

		vr := VerifyEndpoint(ctx, VerifySpec{
			Method:    "tcp",
			Host:      "127.0.0.1",
			Port:      tunPort,
			Token:     token,
			EchoAddr:  net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdPort)),
			EchoCount: 3,
			EchoBytes: 64,
			Timeout:   4 * time.Second,
		})
		cancel()
		<-done
		if vr.OK || vr.Connected || vr.Stage != "mismatch" {
			t.Fatalf("expected mismatch rejection on corrupted echo, got %+v", vr)
		}
	})

	t.Run("AuthOnlyWithoutEchoNeverReportsConnected", func(t *testing.T) {
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		vs, err := StartVerifyServer(ctx, "127.0.0.1", catalog.MethodFakeTCP, token, streamtls.IdentityPath(filepath.Join(dir, "ft")))
		if err != nil {
			t.Fatal(err)
		}
		defer vs.Close()
		vr := VerifyEndpoint(ctx, VerifySpec{
			Method:  catalog.MethodFakeTCP,
			Host:    vs.Host,
			Port:    vs.Port,
			Token:   token,
			Timeout: 3 * time.Second,
		})
		if vr.OK || vr.Connected || vr.Stage != "roundtrip" {
			t.Fatalf("auth-only without payload echo must NOT report connected: %+v", vr)
		}
	})
}

func TestCorruptedUDPEchoRejectedByResponderAndSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tok := NewToken()
	r, err := Serve(ctx, 0, tok)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(r.UDPAddr)
	udpPort := atoiOr(portStr)
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	body := make([]byte, bodyLen)
	_, _ = rand.Read(body)
	ps := probes()
	idx := -1
	for i, p := range ps {
		if p.method == "game-udp" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatal("missing game-udp probe")
	}
	// Seed expected sent body on responder and send a corrupted pong (trailer intact, body flipped).
	r.mu.Lock()
	r.pingBodies[[2]int{idx, 0}] = append([]byte(nil), body...)
	r.mu.Unlock()
	corruptBody := append([]byte(nil), body...)
	corruptBody[0] ^= 0xff
	pkt := buildProbe(ps[idx], kindPong, 0, corruptBody, r.token)
	_, _ = uc.WriteToUDP(pkt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	time.Sleep(100 * time.Millisecond)
	r.mu.Lock()
	got := r.rows[r.probeRow[idx]].Received
	r.mu.Unlock()
	if got != 0 {
		t.Fatalf("responder accepted corrupted pong payload: received=%d", got)
	}
	// Ensure valid intact pong IS accepted.
	good := buildProbe(ps[idx], kindPong, 0, body, r.token)
	_, _ = uc.WriteToUDP(good, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	time.Sleep(100 * time.Millisecond)
	r.mu.Lock()
	got = r.rows[r.probeRow[idx]].Received
	bv := r.rows[r.probeRow[idx]].BytesVerified
	r.mu.Unlock()
	if got != 1 || bv != bodyLen {
		t.Fatalf("responder rejected valid pong payload: received=%d bytes=%d", got, bv)
	}

	// Ensure Result.Status rejects non-ok stage even if Received == Sent.
	bad := Result{Method: "game-udp", Mode: "DIRECT", Sent: Probes, Received: Probes, DownMbps: 100, UpMbps: 100, Stage: "mismatch", Reason: "corrupt"}
	if bad.Status() == "ok" || !bytes.Contains([]byte(bad.Reason), []byte("corrupt")) {
		t.Fatalf("Result.Status() returned %q for mismatch stage", bad.Status())
	}
}
