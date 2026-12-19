package l4

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise both WebSocket endpoints, smux windows and forwarding, not just
// the raw WebSocket writer. One operation is a 256-byte round trip.
func BenchmarkWSMuxForward(b *testing.B) {
	listen := func() net.Listener {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		return ln
	}
	backend := listen()
	defer backend.Close()
	go func() {
		c, e := backend.Accept()
		if e == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	target, carrier := listen(), listen()
	port := target.Addr().(*net.TCPAddr).Port
	ready := make(chan struct{})
	cfg := Config{Transport: "wsmux", Profile: "eco", Role: "iran", LocalIP: "127.0.0.1", Port: carrier.Addr().(*net.TCPAddr).Port, Token: testToken, Forwards: []Forward{{Listen: port, Target: backend.Addr().(*net.TCPAddr).Port}}, OnReady: func() { close(ready) }}
	carrier.Close()
	target.Close()
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()
	failures := make(chan error, 2)
	run := func(c Config) { go func() { failures <- Run(ctx, c, nil) }() }
	run(cfg)
	select {
	case <-ready:
	case err := <-failures:
		b.Fatal(err)
	case <-time.After(5 * time.Second):
		b.Fatal("listener timeout")
	}
	cfg.Role, cfg.RemoteIP, cfg.OnReady = "kharej", "127.0.0.1", nil
	run(cfg)
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	p := make([]byte, 256)
	round := func() {
		if _, err := c.Write(p); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(c, p); err != nil {
			b.Fatal(err)
		}
	}
	round()
	b.SetBytes(512)
	b.ReportAllocs()
	for b.Loop() {
		round()
	}
}

func TestMuxTCPForwardAcrossChunkBoundaries(t *testing.T) {
	wireA, wireB := tcpPair(t)
	sender, err := newCarrierMux(wireA, true, "eco")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := newCarrierMux(wireB, false, "eco")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	tx, err := sender.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	rx, err := receiver.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	in, src := tcpPair(t)
	dst, out := tcpPair(t)
	deadline := time.Now().Add(10 * time.Second)
	in.SetWriteDeadline(deadline)
	out.SetReadDeadline(deadline)
	var sent, received atomic.Int64
	done := make(chan error, 2)
	go func() {
		err := copyCounted(tx, src, &sent, nil, false)
		if e := tx.(muxStream).s.CloseWrite(); err == nil {
			err = e
		}
		done <- err
	}()
	go func() {
		err := copyCounted(dst, rx, &received, nil, false)
		dst.CloseWrite()
		done <- err
	}()
	data := bytes.Repeat([]byte("C-Tunnel"), 3*copyChunk/8+1)
	if _, err := in.Write(data); err != nil {
		t.Fatal(err)
	}
	in.CloseWrite()
	got, err := io.ReadAll(out)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("received %d of %d bytes: %v", len(got), len(data), err)
	}
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("blocked on stream shutdown")
		}
	}
	if sent.Load() != int64(len(data)) || received.Load() != int64(len(data)) {
		t.Fatalf("sent %d, received %d, want %d", sent.Load(), received.Load(), len(data))
	}
}
