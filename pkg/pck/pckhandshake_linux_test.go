//go:build linux

package pck

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testPckHandshakeConn(t *testing.T, server bool, port, local uint16, ip, peer string) *pckConn {
	t.Helper()
	c := &pckConn{
		server: server,
		local:  local,
		port:   port,
		peerIP: net.ParseIP(peer).To4(),
		egress: &pckEgress{
			Iface:   &net.Interface{MTU: 1500},
			LocalIP: net.ParseIP(ip).To4(),
			LinkLen: pckEthHeaderLen,
		},
		options: Options{Handshake: true},
		peers:   make(map[pckPeerKey]*pckPeer),
		done:    make(chan struct{}),
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func feedPckHandshake(c *pckConn, remote *net.UDPAddr, flags TCPFlags, seq, ack uint32, data string) bool {
	frame := assemblePckFrame(make([]byte, pckFrameLen(len(data))), pckFrameParams{
		SrcIP: remote.IP, DstIP: c.egress.LocalIP,
		SrcPort: uint16(remote.Port), DstPort: c.local,
		Flags: flags, Seq: seq, Ack: ack, Payload: []byte(data),
	})
	_, _, accepted := c.accept(frame)
	return accepted
}

func TestPckListenerHandshakeGatesPayload(t *testing.T) {
	c := testPckHandshakeConn(t, true, 9000, 9000, "192.0.2.1", "198.51.100.1")
	remote := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 50000}
	key := handshakePeerKey(remote)
	other := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: remote.Port}
	seq := ^uint32(0) // the opening SYN consumes one byte and wraps to zero

	if feedPckHandshake(c, other, FlagSYN, seq, 0, "") || len(c.peers) != 0 {
		t.Fatal("unexpected peer created handshake state")
	}
	if feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, 1, "early") || len(c.peers) != 0 {
		t.Fatal("payload without a SYN created handshake state")
	}
	if feedPckHandshake(c, remote, FlagSYN, seq, 0, "") {
		t.Fatal("SYN reached the datagram consumer")
	}
	p := c.peers[key]
	if p == nil || p.handshake.ready || p.ack != 0 || p.seq != p.handshake.localISN+1 {
		t.Fatalf("unexpected pending handshake: %+v", p)
	}
	ack := p.seq
	feedPckHandshake(c, remote, FlagSYN, seq, 0, "")
	if c.peers[key] != p {
		t.Fatal("duplicate SYN changed the sequence challenge")
	}
	if feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, ack+1, "wrong ACK") || p.handshake.ready {
		t.Fatal("wrong ACK completed the handshake")
	}
	if feedPckHandshake(c, remote, FlagACK, 1, ack, "") || p.handshake.ready {
		t.Fatal("wrong sequence completed the handshake")
	}
	if feedPckHandshake(c, remote, FlagACK, 0, ack, "") || !p.handshake.ready {
		t.Fatal("final ACK did not open the carrier")
	}
	if feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, ack+1, "future ACK") {
		t.Fatal("payload acknowledged bytes never sent")
	}
	if !feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, ack, "data") || p.ack != 4 {
		t.Fatal("valid established payload did not advance the ACK")
	}
	if !feedPckHandshake(c, remote, FlagPSH|FlagACK, 17, ack, "reordered") {
		t.Fatal("lost datagram blocked subsequent tunnel traffic")
	}

	feedPckHandshake(c, remote, FlagSYN, 80, 0, "")
	r := p.handshake.reopen
	if r == nil || c.peers[key] != p {
		t.Fatal("reopening SYN replaced carrier before answering its challenge")
	}
	feedPckHandshake(c, remote, FlagACK, 81, r.seq, "")
	if c.peers[key] != r || !r.handshake.ready {
		t.Fatal("valid reopening handshake did not replace the old state")
	}
}

func TestPckDialerHandshakeQueuesBeforeSYNACK(t *testing.T) {
	c := testPckHandshakeConn(t, false, 9000, 50000, "198.51.100.1", "192.0.2.1")
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 9000}
	wrongPort := &net.UDPAddr{IP: remote.IP, Port: 9001}
	if n, err := c.WriteTo([]byte("msg"), wrongPort); n != 0 || err == nil {
		t.Fatalf("wrong destination port received an outgoing packet: %d, %v", n, err)
	}
	if n, err := c.WriteTo(make([]byte, 1500-pckOverhead+1), remote); n != 0 || !errors.Is(err, unix.EMSGSIZE) {
		t.Fatalf("oversized datagram was queued: %d, %v", n, err)
	}
	msg := []byte("first")
	if n, err := c.WriteTo(msg, remote); n != len(msg) || err != nil {
		t.Fatalf("queue first datagram: %d, %v", n, err)
	}
	key := handshakePeerKey(remote)
	snapshot := func() (pckHandshake, uint32, uint32) {
		c.mu.Lock()
		defer c.mu.Unlock()
		p := c.peers[key]
		if p == nil {
			t.Fatal("dialer did not create a peer")
		}
		return p.handshake, p.seq, p.ack
	}
	state, ack, _ := snapshot()
	msg[0] = 'x'
	if len(state.pending) != 1 || string(state.pending[0]) != "first" || state.ready {
		t.Fatal("initial data was sent or caller buffer retained")
	}
	feedPckHandshake(c, remote, FlagSYN|FlagACK, 321, ack+1, "")
	if state, seq, _ := snapshot(); state.ready || seq != ack {
		t.Fatal("wrong SYN-ACK opened the carrier")
	}
	feedPckHandshake(c, remote, FlagSYN|FlagACK, 321, ack, "")
	state, seq, reply := snapshot()
	if !state.ready || reply != 322 || len(state.pending) != 0 || seq != ack+5 {
		t.Fatal("valid SYN-ACK did not send the queued datagram")
	}
	if !feedPckHandshake(c, remote, FlagPSH|FlagACK, 322, seq, "reply") {
		t.Fatal("dialer dropped established payload")
	}
}

func TestPckHandshakePeerTableRemainsBounded(t *testing.T) {
	c := testPckHandshakeConn(t, true, 9000, 9000, "192.0.2.1", "")
	now := time.Now()
	remote := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 40000}
	for i := range pckMaxPeers + 1 {
		addr := &net.UDPAddr{IP: remote.IP, Port: remote.Port + i}
		c.acceptPckHandshake(pckSegment{Flags: FlagSYN, Seq: 1}, addr, now)
	}
	if len(c.peers) > pckMaxPeers {
		t.Fatalf("handshake table has %d entries, limit %d", len(c.peers), pckMaxPeers)
	}
}

func TestPckHandshakeListenerGuardScopesKnownPeerWithoutPort(t *testing.T) {
	rules := scopedPckRules("test", 9000, 9000, "eth0", "192.0.2.1", "198.51.100.1", 0)
	output := strings.Join(rules[0], " ")
	incoming := strings.Join(rules[1], " ")
	if !strings.Contains(output, "-o eth0 -s 192.0.2.1 -d 198.51.100.1 --sport 9000") ||
		!strings.Contains(incoming, "-i eth0 -d 192.0.2.1 -s 198.51.100.1 --dport 9000") {
		t.Fatalf("bad listener rule scopes: %v", rules)
	}
}

func TestLoopbackCaptureIncludesLinkHeader(t *testing.T) {
	for _, handshake := range []bool{false, true} {
		egress := &pckEgress{Iface: &net.Interface{Flags: net.FlagLoopback}}
		configurePckEgress(egress, handshake, true, nil)
		if egress.LinkLen != pckEthHeaderLen {
			t.Fatalf("handshake=%t, loopback capture offset=%d want %d", handshake, egress.LinkLen, pckEthHeaderLen)
		}
	}
}
