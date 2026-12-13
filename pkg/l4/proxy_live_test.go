package l4

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func startPublicTCP(t *testing.T, transport string, direct bool, backendPort int, front, back func() bool) int {
	t.Helper()
	carrier, public := freePort(t), freePort(t)
	for carrier == public || public == backendPort {
		public = freePort(t)
	}
	base := Config{Transport: transport, Direct: direct, Port: carrier, Token: testToken, Pool: 16, Conns: 2}
	iran, kharej := base, base
	iran.Role, kharej.Role = "iran", "kharej"
	iran.Forwards = []Forward{{Listen: public, Target: backendPort}}
	iran.RealClientIPEnabled, kharej.RealClientIPEnabled = front, back
	listener, dialer := &iran, &kharej
	if direct {
		listener, dialer = &kharej, &iran
	}
	dialer.RemoteIP = "127.0.0.1"
	if transport == "wssmux" || transport == "quic-datagram" {
		listener.StreamTLS, dialer.StreamTLS = true, true
		listener.StreamIdentityPath, dialer.StreamPin = testStreamIdentity(t)
		if transport == "wssmux" {
			listener.SNI, dialer.SNI = "proxy.test", "proxy.test"
		}
	}
	runTestTunnelEnd(t, *listener, "listening")
	runTestTunnelEnd(t, *dialer, "connection(s)")
	return public
}

func proxyBackend(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func checkPublicHeader(c net.Conn, source, public int) error {
	var expected [28]byte
	copy(expected[:], "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\x7f\x00\x00\x01\x7f\x00\x00\x01")
	binary.BigEndian.PutUint16(expected[24:26], uint16(source))
	binary.BigEndian.PutUint16(expected[26:], uint16(public))
	var wire [28]byte
	if _, err := io.ReadFull(c, wire[:]); err != nil {
		return err
	}
	if wire != expected {
		return fmt.Errorf("header %x, want %x", wire, expected)
	}
	return nil
}

func TestPublicTCPLiveToggle(t *testing.T) {
	for _, tc := range []struct {
		transport string
		direct    bool
	}{
		{"tcp", false}, {"tcpmux", true}, {"wssmux", false}, {"quic-datagram", true},
	} {
		t.Run(fmt.Sprintf("%s-direct-%v", tc.transport, tc.direct), func(t *testing.T) {
			backend := proxyBackend(t)
			var front, back atomic.Bool
			port := startPublicTCP(t, tc.transport, tc.direct, backend.Addr().(*net.TCPAddr).Port, front.Load, back.Load)
			open := func(want string) (net.Conn, net.Conn) {
				t.Helper()
				user, err := net.DialTimeout("tcp4", loopbackAddress(port), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { user.Close() })
				deadline := time.Now().Add(8 * time.Second)
				backend.SetDeadline(deadline)
				peer, err := backend.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { peer.Close() })
				user.SetDeadline(deadline)
				peer.SetDeadline(deadline)
				if want == "address" {
					if err := checkPublicHeader(peer, user.LocalAddr().(*net.TCPAddr).Port, port); err != nil {
						t.Fatal(err)
					}
				}
				if want == "local" {
					var got [16]byte
					if _, err := io.ReadFull(peer, got[:]); err != nil || string(got[:]) != "\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00" {
						t.Fatalf("LOCAL header %x: %v", got, err)
					}
				}
				return user, peer
			}
			relay := func(src, dst net.Conn, msg string) {
				t.Helper()
				if _, err := io.WriteString(src, msg); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, len(msg))
				if _, err := io.ReadFull(dst, b); err != nil || string(b) != msg {
					t.Fatalf("relay %q: %v", b, err)
				}
			}
			old, oldPeer := open("raw")
			back.Store(true)
			hidden, hiddenPeer := open("local")
			relay(hidden, hiddenPeer, "PROXY TCP4 192.0.2.1 192.0.2.2 80 443\r\napplication")
			front.Store(true)
			on, onPeer := open("address")
			relay(old, oldPeer, "first stream stays raw")
			back.Store(false)
			off, offPeer := open("raw")
			relay(on, onPeer, "no second header on the enabled stream")
			relay(off, offPeer, "plain destination with opted-in ingress")
			front.Store(false)
			final, finalPeer := open("raw")
			relay(final, finalPeer, "raw after both toggles")
			relay(oldPeer, old, "original reverse direction")
		})
	}
}
