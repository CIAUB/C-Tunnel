package socks

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// The peer stays idle. Invalid fields must be rejected before any socket I/O.
func TestSOCKSRejectsFieldsThatDoNotFitWire(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	long := strings.Repeat("x", 256)
	for _, test := range []struct {
		user, pass, host string
		port             int
	}{
		{"", "", "", 80}, {"", "", long, 80}, {"", "", "host", -1},
		{"", "", "host", 65536}, {long, "p", "host", 80}, {"u", long, "host", 80},
		{"u", "", "host", 80},
	} {
		err := NegotiateWithin(client, test.user, test.pass, test.host, test.port, time.Second)
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("invalid arguments reached proxy I/O: %v", err)
		}
	}
}

type readErrorConn struct{ net.Conn }

func (readErrorConn) Read([]byte) (int, error) { return 0, net.ErrClosed }

func TestProxyCopyErrorClosesBothDirections(t *testing.T) {
	a, client := net.Pipe()
	b, upstream := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	done := make(chan struct{})
	go func() { defer close(done); RelayTCP(readErrorConn{a}, b, readErrorConn{a}) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reverse copy still blocked after copy error")
	}
}
