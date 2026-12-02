package l4

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ctunnel/pkg/dpi"
)

func TestQUICDatagramForwarding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		direct bool
		obf    bool
		cc     string
		fec    string
		peer   string
	}{
		{"reverse-reno", false, false, "reno", "", "127.0.0.1"},
		{"direct-bbr-obfuscated", true, true, "bbr", "", "::1"},
		{"reverse-adaptive-fec", false, false, "reno", "adaptive", "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fwd := startQUICForward(t, tc.direct, tc.obf, tc.cc, tc.fec, tc.peer, services(t))
			roundTrip(t, fwd, 32<<10, true)

			udp, err := net.Dial("udp", loopbackAddress(fwd))
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			roundTripQUICUDP(t, udp, []byte("initial UDP datagram"))

			roundTripQUICUDP(t, udp, bytes.Repeat([]byte{0x57}, quicFECMaxPayload))
			oversized := 1600
			if tc.fec == "adaptive" {
				oversized = quicFECMaxPayload + 1
			}
			_ = udp.SetDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := udp.Write(make([]byte, oversized)); err != nil {
				t.Fatal(err)
			}
			var buf [1800]byte
			if n, err := udp.Read(buf[:]); n != 0 || err == nil {
				t.Fatalf("oversized datagram must be dropped: got %d bytes and error %v", n, err)
			}
			roundTripQUICUDP(t, udp, []byte("same UDP flow after oversized datagram"))
		})
	}
}

func startQUICForward(t *testing.T, direct, obf bool, cc, fec, peer string, target int) int {
	t.Helper()
	identity, pin := testStreamIdentity(t)
	port, fwd := freePort(t), freePort(t)
	base := Config{
		Transport: "quic-datagram", Direct: direct, Port: port,
		Token: testToken, Conns: 1, QUICObfuscate: obf, QUICCongestion: cc, FECMode: fec,
	}
	iran, kharej := base, base
	iran.Role, kharej.Role = "iran", "kharej"
	iran.Forwards = []Forward{{Listen: fwd, Target: target}}
	if direct {
		iran.RemoteIP, iran.StreamPin, kharej.StreamIdentityPath = peer, pin, identity
		runTestTunnelEnd(t, kharej, "listening")
		runTestTunnelEnd(t, iran, "connection(s)")
	} else {
		kharej.RemoteIP, kharej.StreamPin, iran.StreamIdentityPath = peer, pin, identity
		runTestTunnelEnd(t, iran, "listening")
		runTestTunnelEnd(t, kharej, "connection(s)")
	}
	return fwd
}

func roundTripQUICUDP(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	var buf [2048]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("UDP echo got %q, want %q", buf[:n], payload)
	}
}

// A QUIC peer can replenish credit while the tunnel link and readiness channel
// stay unchanged.
func TestQUICStreamWaitsForReplenishedCredit(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	mux := &quicCreditFixture{stream: local, checked: make(chan struct{})}
	s := &server{
		cfg: &Config{Transport: "quic-datagram"}, ready: make(chan struct{}),
		sessions: []muxSession{{sess: mux}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := make(chan error, 1)
	go func() {
		stream, err := s.stream(ctx, streamTarget{kind: kindTCP, port: 1234})
		if err == nil {
			_ = stream.Close()
		}
		got <- err
	}()
	select {
	case <-mux.checked:
		mux.credit.Store(true)
	case <-ctx.Done():
		t.Fatal("QUIC stream credit was not checked")
	}
	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	var header [3]byte
	if _, err := io.ReadFull(remote, header[:]); err != nil {
		t.Fatalf("waiting for a stream after credit became available: %v", err)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}

type quicCreditFixture struct {
	credit  atomic.Bool
	once    sync.Once
	stream  net.Conn
	checked chan struct{}
}

func (f *quicCreditFixture) OpenStream() (net.Conn, error) {
	if f.credit.Load() {
		return f.stream, nil
	}
	f.once.Do(func() { close(f.checked) })
	return nil, errors.New("stream credit unavailable")
}

func (f *quicCreditFixture) AcceptStream() (net.Conn, error) { return nil, net.ErrClosed }
func (f *quicCreditFixture) Close() error                    { return f.stream.Close() }
func (f *quicCreditFixture) CloseChan() <-chan struct{}      { return nil }

func TestQUICFECWireRecoveryAndDedup(t *testing.T) {
	const group = 24
	makeOriginal := func(shard byte, payload string) []byte {
		var header [quicFECHeader + quicFlowHeaderSize]byte
		binary.BigEndian.PutUint32(header[1:5], group)
		header[5] = shard
		binary.BigEndian.PutUint64(header[quicFECHeader:], 73)
		return append(header[:], payload...)
	}
	first := makeOriginal(dpi.ShardData0, "lost original")
	second := makeOriginal(dpi.ShardData1, "second")
	var parity [128]byte
	parity[0], parity[5] = quicFECParity, dpi.ShardParity
	binary.BigEndian.PutUint32(parity[1:5], group)
	recovery := dpi.PutXORParity(parity[quicFECHeader:], first, second)

	f := newQUICFEC()
	var got []string
	deliver := func(data []byte) {
		if binary.BigEndian.Uint64(data) != 73 {
			t.Fatal("recovered frame has wrong flow ID")
		}
		got = append(got, string(data[quicFlowHeaderSize:]))
	}
	f.receive(second, deliver)
	f.receive(parity[:quicFECHeader+len(recovery)], deliver)
	f.receive(first, deliver) // A late original must not be delivered again.
	if len(got) != 2 || got[0] != "second" || got[1] != "lost original" {
		t.Fatalf("got %q, want first-arriving original and one recovery", got)
	}
}
