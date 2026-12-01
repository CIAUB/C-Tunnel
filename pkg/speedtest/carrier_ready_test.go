package speedtest

import (
	"net"
	"sync"
	"testing"
	"time"
)

func TestCarrierSamplesAfterFirstVerifiedPayload(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	defer func() { _ = ln.Close(); <-done }()
	go func() {
		defer close(done)
		var conns []net.Conn
		for range CarrierStreams {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			conns = append(conns, c)
		}
		// Handshakes and hellos succeed immediately. Delay the responders
		// beyond the entire requested sample, then transfer real records.
		time.Sleep(250 * time.Millisecond)
		var wg sync.WaitGroup
		for _, c := range conns {
			wg.Go(func() { serveSpeedOrEcho(c) })
		}
		wg.Wait()
	}()
	mbps, err := carrierDirection(t.Context(), ln.Addr().String(), 'D', []byte("frp+vxlan"), 10*time.Millisecond, 100*time.Millisecond, nil)
	if err != nil || mbps <= 0 {
		t.Fatalf("delayed carrier payload measured %g Mbps, %v", mbps, err)
	}
}
