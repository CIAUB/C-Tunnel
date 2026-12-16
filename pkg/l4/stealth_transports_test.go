package l4

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

func TestZeroInterfaceStealthAndGamingTransports(t *testing.T) {
	// Local echo backend representing a service on Kharej 127.0.0.1:<target>.
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	targetPort := backend.Addr().(*net.TCPAddr).Port

	cases := []struct {
		transport string
		direct    bool
	}{
		{"stealth-tcp", false},
		{"stealth-tcp", true},
		{"stealth-ws", false},
		{"game-dtls", false},
		{"game-dtls", true},
		{"game-udp", false},
		{"game-fec", false},
		{"game-dup", false},
		{"wg-stealth", false},
		{"rudp-fec", false},
	}

	for _, tc := range cases {
		mode := "reverse"
		if tc.direct {
			mode = "direct"
		}
		t.Run(tc.transport+"-"+mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			tok := catalog.GenerateToken()
			tunPort := freeTestPort(t)
			fwdPort := freeTestPort(t)
			for fwdPort == tunPort {
				fwdPort = freeTestPort(t)
			}

			iranCfg := Config{
				Role:      "iran",
				Transport: tc.transport,
				Direct:    tc.direct,
				Port:      tunPort,
				Token:     tok,
				Padding:   16,
				Profile:   catalog.ProfileEco,
				Conns:     1,
				Forwards:  []Forward{{Listen: fwdPort, Target: targetPort}},
			}
			khCfg := Config{
				Role:      "kharej",
				Transport: tc.transport,
				Direct:    tc.direct,
				Port:      tunPort,
				Token:     tok,
				Padding:   16,
				Profile:   catalog.ProfileEco,
				Conns:     1,
				Forwards:  []Forward{{Listen: fwdPort, Target: targetPort}},
			}
			if tc.direct {
				iranCfg.RemoteIP = "127.0.0.1"
			} else {
				khCfg.RemoteIP = "127.0.0.1"
			}

			var iranSt, khSt Stats
			iranErr := make(chan error, 1)
			khErr := make(chan error, 1)
			listener, dialer := iranCfg, khCfg
			listenErr, dialErr := iranErr, khErr
			if tc.direct {
				listener, dialer = khCfg, iranCfg
				listenErr, dialErr = khErr, iranErr
			}
			ready := make(chan struct{})
			listener.OnReady = func() { close(ready) }
			listenStats, dialStats := &iranSt, &khSt
			if tc.direct {
				listenStats, dialStats = &khSt, &iranSt
			}
			go func() { listenErr <- Run(ctx, listener, listenStats) }()
			select {
			case <-ready:
			case err := <-listenErr:
				t.Fatalf("listener exited early: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			go func() { dialErr <- Run(ctx, dialer, dialStats) }()

			// Wait for the tunnel link to come up.
			deadline := time.Now().Add(8 * time.Second)
			for iranSt.Links.Load() == 0 && time.Now().Before(deadline) {
				select {
				case err := <-iranErr:
					t.Fatalf("iran exited early: %v", err)
				case err := <-khErr:
					t.Fatalf("kharej exited early: %v", err)
				default:
				}
				time.Sleep(50 * time.Millisecond)
			}
			if iranSt.Links.Load() == 0 {
				t.Fatalf("%s (%s): link never came up", tc.transport, mode)
			}

			// Link readiness does not guarantee a forward that was busy at
			// startup has bound yet. Keep the first successful connection.
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdPort))
			var c net.Conn
			var err error
			for {
				c, err = net.DialTimeout("tcp4", addr, 3*time.Second)
				if !errors.Is(err, syscall.ECONNREFUSED) || time.Now().After(deadline) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err != nil {
				t.Fatalf("dial forward: %v", err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			payload := bytes.Repeat([]byte("ctunnel-zero-iface-"), 200)
			if _, err := c.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch")
			}
			cancel()
		})
	}
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func TestDPIKCPDialerSharesPacketSequence(t *testing.T) {
	for _, direct := range []bool{false, true} {
		role, peerRole := "kharej", "iran"
		if direct {
			role, peerRole = peerRole, role
		}
		t.Run(role, func(t *testing.T) {
			cfg := Config{
				Role: role, Direct: direct, Transport: "game-udp", Token: catalog.GenerateToken(),
				RemoteIP: "127.0.0.1", Port: 1, Conns: 2,
			}
			if err := cfg.check(); err != nil {
				t.Fatal(err)
			}
			first, err := newDPIPacketConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			second, err := newDPIPacketConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			peer, err := newDPIPacketConn(nil, &Config{Role: peerRole, Transport: cfg.Transport, Token: cfg.Token})
			if err != nil {
				t.Fatal(err)
			}
			for i, conn := range []*dpiPacketConn{first, second, first, second} {
				payload := []byte{byte(i)}
				got, err := peer.rx.Open(nil, conn.tx.Seal(nil, payload, 16))
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("packet %d: got %x, error %v", i, got, err)
				}
			}
		})
	}
}

func TestDPIKCPLeavesSingleSocketAndFECSequencesIndependent(t *testing.T) {
	for _, tc := range []struct {
		transport string
		conns     int
	}{
		{"game-udp", 1},
		{"game-fec", 2},
		{"rudp-fec", 2},
	} {
		t.Run(tc.transport, func(t *testing.T) {
			cfg := Config{
				Role: "kharej", Transport: tc.transport, Token: catalog.GenerateToken(),
				RemoteIP: "127.0.0.1", Port: 1, Conns: tc.conns,
			}
			if err := cfg.check(); err != nil {
				t.Fatal(err)
			}
			if cfg.sharedTX != nil {
				t.Fatal("packet sequence unexpectedly shared")
			}
			if cfg.Conns != 1 {
				t.Fatalf("dialer uses %d independent carriers, want 1", cfg.Conns)
			}
		})
	}
}

func TestGameDUPAcceptsBothDialedSockets(t *testing.T) {
	newSocket := func() *net.UDPConn {
		t.Helper()
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	token := catalog.GenerateToken()
	cfg := Config{
		Role: "kharej", Transport: "game-dup", Token: token,
		RemoteIP: "127.0.0.1", Port: 1, Conns: 2,
	}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	receiver, err := newDPIPacketConn(newSocket(), &Config{Role: "iran", Transport: cfg.Transport, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	for _, payload := range []string{"first socket", "second socket"} {
		sender, err := newDPIPacketConn(newSocket(), &cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sender.WriteTo([]byte(payload), receiver.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		var got [64]byte
		n, addr, err := receiver.ReadFrom(got[:])
		if err != nil {
			t.Fatal(err)
		}
		if string(got[:n]) != payload || addr.String() != sender.LocalAddr().String() {
			t.Fatalf("got %q from %s, want %q from %s", got[:n], addr, payload, sender.LocalAddr())
		}
	}
}

func TestLegacyStealthSocketsShareOnlySendCipher(t *testing.T) {
	for _, transport := range []string{"stealth-tcp", "stealth-ws"} {
		t.Run(transport, func(t *testing.T) {
			cfg := Config{Role: "iran", Transport: transport, Token: catalog.GenerateToken(), Port: 1}
			if err := cfg.check(); err != nil {
				t.Fatal(err)
			}
			first, err := newStealthRecordConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			second, err := newStealthRecordConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			if first.tx != second.tx || first.rx == second.rx {
				t.Fatal("sockets must share their send sequence and own their receive window")
			}
		})
	}
}

func TestDPIKCPUsesFramedPacketIO(t *testing.T) {
	var packet net.PacketConn = &dpiPacketConn{}
	if _, ok := packet.(syscall.Conn); ok {
		t.Fatal("KCP must not access the raw socket behind the framing layer")
	}
	if _, ok := packet.(interface {
		ReadMsgUDP([]byte, []byte) (int, int, int, *net.UDPAddr, error)
	}); ok {
		t.Fatal("KCP must read through the framed packet connection")
	}
}
