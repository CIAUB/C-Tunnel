package l4

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Framed carriers expose a stream Read but cannot be spliced to a TCP socket.
type benchmarkCarrierReader struct {
	net.Conn
	reader *bytes.Reader
}

func (r *benchmarkCarrierReader) Read(p []byte) (int, error)      { return r.reader.Read(p) }
func (r *benchmarkCarrierReader) SetReadDeadline(time.Time) error { return nil }

func BenchmarkCopyCarrierToTCP(b *testing.B) {
	dst, sink := tcpPair(b)
	go io.Copy(io.Discard, sink)
	payload := make([]byte, 1<<20)
	src := &benchmarkCarrierReader{reader: bytes.NewReader(nil)}
	var count atomic.Int64
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		src.reader.Reset(payload)
		if err := copyCounted(dst, src, &count, nil, false); err != nil {
			b.Fatal(err)
		}
	}
	if got := count.Load(); got != int64(b.N)*int64(len(payload)) {
		b.Errorf("sent %d bytes in %d transfers", got, b.N)
	}
}

func BenchmarkUDPForwardRoundTrip(b *testing.B) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	sender, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Fatal(err)
	}
	defer sender.Close()
	carrier, backend := net.Pipe()
	defer backend.Close()
	defer carrier.Close()
	s := &server{cfg: &Config{Transport: "tcp"}, st: &Stats{}}
	s.pool.push(pooledConn{c: carrier})
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()
	go s.serveUDP(ctx, pc, 8080)
	go func() {
		if _, _, err := readHeader(backend); err != nil {
			return
		}
		io.Copy(backend, backend)
	}()
	payload := bytes.Repeat([]byte{42}, 256)
	reply := make([]byte, len(payload))
	exchange := func() {
		if _, err := sender.Write(payload); err != nil {
			b.Fatal(err)
		}
		n, err := sender.Read(reply)
		if err != nil || !bytes.Equal(payload, reply[:n]) {
			b.Fatalf("reply length %d, err %v", n, err)
		}
	}
	if err := sender.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		b.Fatal(err)
	}
	exchange()
	b.SetBytes(int64(2 * len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		exchange()
	}
}

func TestCanceledPlainCarrierHandshake(t *testing.T) {
	for _, tc := range []struct {
		name, magic string
		fallback    int32
	}{
		{"v3", magicV3, 0}, {"cached-v2", magicV2, 2}, {"cached-v1", magicV1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg := &Config{RemoteIP: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Transport: "tcp", Token: testToken}
			guard := NewPeerGuard(testToken, false, "")
			guard.fallback.Store(tc.fallback)
			done := make(chan error, 1)
			go func() {
				conn, _, err := dialAndHandshake(ctx, cfg, guard, [runIDLen]byte{1})
				if conn != nil {
					conn.Close()
				}
				done <- err
			}()
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			var head [4]byte
			if _, err = io.ReadFull(peer, head[:]); err != nil || string(head[:]) != tc.magic {
				t.Fatalf("hello %q, err %v", head, err)
			}
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("canceled handshake succeeded")
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatal("canceled handshake still waiting for peer")
			}
		})
	}
}
