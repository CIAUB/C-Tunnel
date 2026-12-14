package l4

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

// The expected octets use the on-wire specification independently of the encoder.
func TestRealClientIPHeader(t *testing.T) {
	for _, tc := range []struct {
		name, src, dst, hex string
	}{
		{"ipv4", "192.0.2.9:12345", "198.51.100.7:443", "2111000cc0000209c6336407303901bb"},
		{"mapped", "[::ffff:192.0.2.9]:12345", "[::ffff:198.51.100.7]:443", "2111000cc0000209c6336407303901bb"},
		{"ipv6", "[2001:db8::1]:12345", "[2001:db8::2]:443", "2121002420010db800000000000000000000000120010db8000000000000000000000002303901bb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, err := publicTCPTarget(8443, netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst))
			if err != nil {
				t.Fatal(err)
			}
			want, err := hex.DecodeString("0d0a0d0a000d0a515549540a" + tc.hex)
			if err != nil {
				t.Fatal(err)
			}
			var buf [52]byte
			if got := target.proxyHeader(&buf); !bytes.Equal(got, want) {
				t.Fatalf("header %x, want %x", got, want)
			}
		})
	}
	if _, err := publicTCPTarget(80, netip.MustParseAddrPort("127.0.0.1:80"), netip.MustParseAddrPort("[::1]:80")); err == nil {
		t.Fatal("mixed families accepted")
	}
}

func TestRealClientIPRequiresAuthenticatedEndpoints(t *testing.T) {
	target, err := publicTCPTarget(443, netip.MustParseAddrPort("192.0.2.1:80"), netip.MustParseAddrPort("192.0.2.2:90"))
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	auth := &sessionAuth{key: deriveAuthKey(testToken)}
	if err := writeHeaderAuth(&wire, nil, target); !errors.Is(err, ErrUnsealedTarget) {
		t.Fatalf("unsealed write: %v", err)
	}
	if _, err := readHeaderAuth(bytes.NewReader([]byte{kindTCP4, 1, 187}), nil); !errors.Is(err, ErrUnsealedTarget) {
		t.Fatalf("unsealed read: %v", err)
	}
	if err := writeHeaderAuth(&wire, auth, target); err != nil {
		t.Fatal(err)
	}
	encoded := wire.Bytes()
	decoded, err := readHeaderAuth(bytes.NewReader(encoded), auth)
	if err != nil || decoded != target {
		t.Fatalf("target round trip: %+v, %v", decoded, err)
	}
	for i := sealHeaderSz; i < len(encoded); i++ {
		encoded[i] ^= 1
		if _, err := readHeaderAuth(bytes.NewReader(encoded), auth); !errors.Is(err, ErrUnsealedTarget) {
			t.Fatalf("modified byte %d: %v", i, err)
		}
		encoded[i] ^= 1
	}
	for i := sealHeaderSz; i < len(encoded); i++ {
		if _, err := readHeaderAuth(bytes.NewReader(encoded[:i]), auth); err == nil {
			t.Fatalf("accepted truncated header of %d bytes", i)
		}
	}
}

func TestRealClientIPForwarding(t *testing.T) {
	for _, tc := range []struct {
		name, transport, host, addresses string
		on, direct, tls                  bool
	}{
		{"ipv4-pool", "tcp", "127.0.0.1", "2111000c7f0000017f000001", true, false, false},
		{"ipv6-mux", "tcpmux", "::1", "212100240000000000000000000000000000000100000000000000000000000000000001", true, true, true},
		{"mapped-mux", "tcpmux", "::ffff:127.0.0.1", "2111000c7f0000017f000001", true, false, true},
		{"off", "tcpmux", "127.0.0.1", "", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			port, fwd := freePort(t), freePort(t)
			for fwd == port {
				fwd = freePort(t)
			}
			base := Config{Transport: tc.transport, Direct: tc.direct, Port: port, Token: testToken, Pool: 1, Conns: 1, SendRealClientIP: tc.on, StreamTLS: tc.tls}
			iran, kharej := base, base
			iran.Role, kharej.Role = "iran", "kharej"
			iran.Forwards = []Forward{{Listen: fwd, Target: backend.Addr().(*net.TCPAddr).Port}}
			listener, dialer := &iran, &kharej
			if tc.direct {
				listener, dialer = &kharej, &iran
			}
			dialer.RemoteIP = "127.0.0.1"
			if tc.tls {
				listener.StreamIdentityPath, dialer.StreamPin = testStreamIdentity(t)
			}
			runTestTunnelEnd(t, *listener, "listening")
			runTestTunnelEnd(t, *dialer, "connection(s)")
			user, err := net.DialTimeout("tcp", net.JoinHostPort(tc.host, strconv.Itoa(fwd)), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer user.Close()
			deadline := time.Now().Add(8 * time.Second)
			user.SetDeadline(deadline)
			backend.SetDeadline(deadline)
			accepted, err := backend.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			accepted.SetDeadline(deadline)
			if tc.on {
				want, err := hex.DecodeString("0d0a0d0a000d0a515549540a" + tc.addresses)
				if err != nil {
					t.Fatal(err)
				}
				want = binary.BigEndian.AppendUint16(want, uint16(user.LocalAddr().(*net.TCPAddr).Port))
				want = binary.BigEndian.AppendUint16(want, uint16(fwd))
				got := make([]byte, len(want))
				// A server-first application must see the header even while the user is silent.
				if _, err := io.ReadFull(accepted, got); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("header %x, want %x: %v", got, want, err)
				}
			}
			payload := []byte("PROXY TCP4 192.0.2.1 192.0.2.2 80 443\r\napplication data")
			if _, err := user.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(accepted, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("backend payload %q, want %q: %v", got, payload, err)
			}
			if _, err := accepted.Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(user, got[:2]); err != nil || string(got[:2]) != "ok" {
				t.Fatalf("reply %q: %v", got[:2], err)
			}
		})
	}
}

func TestRealClientIPRejectsMismatchedPeer(t *testing.T) {
	for _, on := range []bool{true, false} {
		listener := Config{Transport: "tcp", Token: testToken, SendRealClientIP: on}
		dialer := Config{Transport: "tcp", Token: testToken, SendRealClientIP: !on}
		left, right := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer right.Close()
			_, _, _, err := listener.acceptCarrier(context.Background(), right, nil)
			done <- err
		}()
		_, err := clientHandshakeV3(left, deriveAuthKey(testToken), dialer.authTransport(), [runIDLen]byte{})
		left.Close()
		if err == nil || !errors.Is(<-done, errAuth) {
			t.Fatal("mismatched settings authenticated")
		}
	}
}

func BenchmarkRealClientIPEncode(b *testing.B) {
	src, dst := netip.MustParseAddrPort("[2001:db8::1]:12345"), netip.MustParseAddrPort("[2001:db8::2]:443")
	var buf [52]byte
	b.ReportAllocs()
	for b.Loop() {
		target, err := publicTCPTarget(8443, src, dst)
		if err != nil {
			b.Fatal(err)
		}
		target.proxyHeader(&buf)
	}
}

// A 2.2 listener closes unknown handshakes. The retry must still mutually
// authenticate with the v3 transport domain selected by the administrator.
func TestPublicTCPDialToV22(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		l := proxyBackend(t)
		domain := "tcp"
		if enabled {
			domain += "/proxy-v2"
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() {
			first, err := l.AcceptTCP()
			if err != nil {
				done <- err
				return
			}
			var head [4]byte
			_, err = io.ReadFull(first, head[:])
			first.Close()
			if err != nil || string(head[:]) != magicV4 {
				done <- errors.New("missing v4 attempt")
				return
			}
			conn, err := l.AcceptTCP()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			_, auth, err := serverHandshakeAuth(conn, testToken, domain, nil, true)
			if err == nil && (auth.publicTCP || auth.legacyProxy != enabled) {
				err = errors.New("unexpected v3 session policy")
			}
			done <- err
		}()
		cfg := &Config{Transport: "tcp", Token: testToken, Port: l.Addr().(*net.TCPAddr).Port, RemoteIP: "127.0.0.1", SendRealClientIP: enabled}
		conn, auth, err := dialAndHandshake(ctx, cfg, NewPeerGuard(testToken, true, ""), [runIDLen]byte{1})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if auth == nil || auth.publicTCP || auth.legacyProxy != enabled {
			t.Fatalf("unexpected negotiated policy for %v", enabled)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestPublicTCPAuthenticatedAddressRequest(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	auth := &sessionAuth{key: deriveAuthKey(testToken), publicTCP: true}
	target, err := publicTCPTarget(443, netip.MustParseAddrPort("192.0.2.5:45555"), netip.MustParseAddrPort("198.51.100.2:443"))
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- (&Config{}).writeTarget(a, auth, target) }()
	offer, err := readHeaderAuth(b, auth)
	if err != nil || offer.kind != kindPublicTCP || offer.addressBlock() != nil {
		t.Fatalf("invalid public offer %d: %v", offer.kind, err)
	}
	// A reply authenticated for another stream cannot solicit either endpoint.
	offer.endpoints[0] ^= 1
	if err := writeHeaderAuth(b, offer.replyAuth(auth), streamTarget{kind: kindRequestIP, port: target.port}); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrUnsealedTarget) {
		t.Fatalf("mismatched stream request: %v", err)
	}
}

func BenchmarkPublicTCPNegotiation(b *testing.B) {
	for _, tc := range []struct {
		name            string
		enabled, modern bool
	}{{"v22-off", false, false}, {"v22-on", true, false}, {"v4-off", false, true}, {"v4-on", true, true}} {
		b.Run(tc.name, func(b *testing.B) {
			auth := &sessionAuth{key: deriveAuthKey(testToken), legacyProxy: !tc.modern && tc.enabled, publicTCP: tc.modern}
			cfg := Config{SendRealClientIP: tc.enabled}
			target, err := publicTCPTarget(8443, netip.MustParseAddrPort("[2001:db8::1]:12345"), netip.MustParseAddrPort("[2001:db8::2]:443"))
			if err != nil {
				b.Fatal(err)
			}
			if !tc.enabled {
				target = streamTarget{kind: kindPublicRaw, port: target.port}
			}
			a, p := net.Pipe()
			exit := make(chan error, 1)
			go func() {
				for {
					_, err := cfg.readTarget(p, auth)
					if err != nil {
						exit <- err
						return
					}
				}
			}()
			b.ReportAllocs()
			for b.Loop() {
				if err := cfg.writeTarget(a, auth, target); err != nil {
					b.Fatal(err)
				}
			}
			a.Close()
			p.Close()
			<-exit
		})
	}
}

func TestPublicTCPIncompatibleLegacyCarrierReturnsPromptly(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	s := &server{cfg: &Config{Transport: "tcp"}, st: &Stats{}, ready: make(chan struct{})}
	s.pool.push(pooledConn{c: a, auth: &sessionAuth{legacyProxy: true}})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// A public accept after opt-out must not send bare payload down a legacy
	// carrier that authenticated with /proxy-v2.
	_, err := s.stream(ctx, streamTarget{kind: kindPublicRaw, port: 80})
	if !errors.Is(err, ErrUnsealedTarget) {
		t.Fatalf("mismatched legacy carrier: %v", err)
	}
}

func TestPublicTargetNegotiationDeadline(t *testing.T) {
	target, err := publicTCPTarget(443, netip.MustParseAddrPort("192.0.2.1:1111"), netip.MustParseAddrPort("192.0.2.2:443"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		delay       time.Duration
		ready       bool
		wantSuccess bool
		wantElapsed time.Duration
	}{
		{"delayed-reply", 6 * time.Second, true, true, 6 * time.Second},
		{"unresponsive-peer", 0, true, false, handshakeTimeout},
		{"empty-pool", 0, false, false, streamWait},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := &Config{Transport: "udp", SendRealClientIP: true}
				s := &server{cfg: cfg, st: &Stats{}, ready: make(chan struct{})}
				if tc.ready {
					local, remote := net.Pipe()
					defer remote.Close()
					auth := &sessionAuth{key: deriveAuthKey(testToken), publicTCP: true}
					s.pool.push(pooledConn{c: local, auth: auth})
					if tc.wantSuccess {
						done := make(chan struct{})
						defer func() { remote.Close(); <-done }()
						go func() {
							defer close(done)
							// The carrier is already available. Only the authenticated
							// peer response is delayed, as on a congested carrier.
							got, err := cfg.readTarget(&slowWriteConn{Conn: remote, delay: tc.delay}, auth)
							if err != nil || got != target {
								t.Errorf("peer received target %+v, err %v", got, err)
								return
							}
							_, _ = remote.Write([]byte("banner"))
						}()
					}
				}
				started := time.Now()
				st, err := s.stream(t.Context(), target)
				if elapsed := time.Since(started); elapsed != tc.wantElapsed {
					t.Errorf("setup took %v, want %v", elapsed, tc.wantElapsed)
				}
				if !tc.wantSuccess {
					if err == nil {
						st.Close()
						t.Fatal("stalled stream opened")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				var banner [6]byte
				if _, err := io.ReadFull(st, banner[:]); err != nil || string(banner[:]) != "banner" {
					t.Fatalf("server-first banner %q, %v", banner, err)
				}
			})
		})
	}
}

func TestPublicTargetPeerRestartDuringNegotiation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &Config{Transport: "udp", Token: testToken, SendRealClientIP: true, Logf: t.Logf}
		s := &server{cfg: cfg, ready: make(chan struct{}), st: &Stats{}}
		connect := func(run byte) (net.Conn, *sessionAuth) {
			local, remote := net.Pipe()
			s.pending.take("test")
			done := make(chan struct{})
			go func() { defer close(done); s.admit(t.Context(), local, "test") }()
			auth, err := clientHandshakeSealed(remote, deriveAuthKey(testToken), magicV4, publicTCPDomain(cfg.Transport), [runIDLen]byte{run})
			if err != nil {
				t.Fatal(err)
			}
			<-done
			return remote, auth
		}
		old, oldAuth := connect(1)
		defer old.Close()
		target, err := publicTCPTarget(443, netip.MustParseAddrPort("192.0.2.1:1111"), netip.MustParseAddrPort("192.0.2.2:443"))
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			st, err := s.stream(t.Context(), target)
			if err == nil {
				st.Close()
			}
			result <- err
		}()
		if _, err := readHeaderAuth(old, oldAuth); err != nil {
			t.Fatal(err)
		}
		// A lost UDP peer leaves a silent carrier after the offer is sent.
		// The new peer proves a different process identity during setup.
		fresh, auth := connect(2)
		defer fresh.Close()
		peerDone := make(chan struct{})
		go func() { defer close(peerDone); _, _ = cfg.readTarget(fresh, auth) }()
		started := time.Now()
		err = <-result
		fresh.Close()
		<-peerDone
		if err != nil || time.Since(started) != 0 {
			t.Fatalf("setup after authenticated restart took %v: %v", time.Since(started), err)
		}
	})
}
