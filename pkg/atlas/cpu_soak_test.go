package atlas

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestAtlasBlockedUDPProbeBackoff(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dial, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.Accept()
	if err != nil {
		dial.Close()
		t.Fatal(err)
	}
	defer c.Close()

	// Bind a UDP socket on the dialer and a blackhole UDP listener that never replies.
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: l.Addr().(*net.TCPAddr).Port})
	if err != nil {
		dial.Close()
		t.Fatal(err)
	}
	defer srvUDP.Close()
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		dial.Close()
		t.Fatal(err)
	}

	key := bytes.Repeat([]byte{9}, 32)
	sess, err := New(dial, true, cliUDP, key)
	if err != nil {
		dial.Close()
		cliUDP.Close()
		t.Fatal(err)
	}
	defer sess.Close()

	// Count raw UDP probe packets arriving while peer never sends any pong.
	_ = srvUDP.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	var buf [2048]byte
	probes := 0
	for {
		_, _, err := srvUDP.ReadFromUDP(buf[:])
		if err != nil {
			break
		}
		probes++
	}
	// Without backoff at 60ms cadence, 2.5s emits ~41 probes. With exponential backoff
	// (60ms -> 2s), it emits <= 12 probes and keeps dropping on longer outages.
	t.Logf("atlas blocked-udp probes in 2.5s=%d", probes)
	if probes > 12 {
		t.Fatalf("atlas blocked UDP probe storm: got %d probes in 2.5s (want <= 12)", probes)
	}
	if probes < 3 {
		t.Fatalf("atlas stopped probing too early: got %d probes in 2.5s", probes)
	}
}
