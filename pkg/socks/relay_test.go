package socks

import (
	"io"
	"net"
	"testing"
	"time"
)

func relayTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	b, err := ln.(*net.TCPListener).AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return a, b
}

type wrappedRelayConn struct{ net.Conn }

func (c wrappedRelayConn) CloseWrite() error { return c.Conn.(*net.TCPConn).CloseWrite() }

func TestRelayHalfCloseWaitsForProgress(t *testing.T) {
	for _, tc := range []struct {
		name string
		wrap bool
	}{{"client-FIN", false}, {"upstream-FIN-wrapped", true}} {
		t.Run(tc.name, func(t *testing.T) {
			const idle = 200 * time.Millisecond
			client, a := relayTCPPair(t)
			upstream, b := relayTCPPair(t)
			var clientConn net.Conn = a
			sender, receiver := upstream, client
			if tc.wrap {
				clientConn = wrappedRelayConn{a}
				sender, receiver = client, upstream
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				relayTCP(clientConn, b, clientConn, idle)
			}()
			for _, c := range []*net.TCPConn{client, upstream} {
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			}
			// The idle limit starts only once the first FIN has crossed the relay.
			time.Sleep(idle + idle/4)
			if err := receiver.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if data, err := io.ReadAll(sender); len(data) != 0 || err != nil {
				t.Fatalf("expected FIN: got %q, %v", data, err)
			}
			var payload [1]byte
			for i := 0; i < 16; i++ {
				time.Sleep(idle / 6)
				if _, err := sender.Write([]byte{byte(i)}); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(receiver, payload[:]); err != nil || payload[0] != byte(i) {
					t.Fatalf("delayed response %d: got %v, %v", i, payload, err)
				}
			}
			// Leave sender open and silent. Neither endpoint needs to send a second FIN.
			select {
			case <-done:
			case <-time.After(3*idle + time.Second):
				t.Fatal("silent half-closed relay remained open")
			}
			if _, err := receiver.Read(payload[:]); err != io.EOF {
				t.Fatalf("idle relay did not close the receiving socket: %v", err)
			}
		})
	}
}
