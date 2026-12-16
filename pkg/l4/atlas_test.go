package l4

import (
	"net"
	"strconv"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

func TestAtlasReverse(t *testing.T) {
	target := services(t)
	fwd := startSecureTunnel(t, catalog.MethodAtlas, false, false, target)
	roundTrip(t, fwd, 32768, true)
	// Exercise a burst before the first datagram has opened its target.
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var seen [8]bool
	for i := range seen {
		if _, err := c.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range seen {
		var b [2]byte
		n, err := c.Read(b[:])
		if err != nil || n != 1 || int(b[0]) >= len(seen) || seen[b[0]] {
			t.Fatalf("initial UDP burst: reply %d, bytes=%x, error=%v", i, b[:n], err)
		}
		seen[b[0]] = true
	}
	udpTrip(t, fwd)
}

func TestAtlasRequiresIdentity(t *testing.T) {
	_, pin := testStreamIdentity(t)
	for _, c := range []Config{
		{Role: "kharej", RemoteIP: "127.0.0.1"},
		{Role: "iran", Direct: true, StreamPin: pin, RemoteIP: "127.0.0.1"},
	} {
		c.Token, c.Transport, c.Port = testToken, catalog.MethodAtlas, 6000
		if err := c.check(); err == nil {
			t.Fatal("accepted invalid Atlas identity or direction")
		}
	}
}
