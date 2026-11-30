package streamtls_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/streamtls"
)

type wrapResult struct {
	conn net.Conn
	err  error
}

type halfCloser interface {
	CloseWrite() error
}

func configs(t testing.TB) (*tls.Config, *tls.Config) {
	t.Helper()
	path := streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	server, err := streamtls.ServerConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	client, err := streamtls.ClientConfig(strings.ToUpper(pin))
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func wrapPair(t testing.TB, clientWire, serverWire net.Conn, opts streamtls.Options) (net.Conn, net.Conn) {
	t.Helper()
	t.Cleanup(func() {
		clientWire.Close()
		serverWire.Close()
	})
	clientConfig, serverConfig := configs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ready := make(chan wrapResult, 1)
	go func() {
		conn, err := streamtls.Wrap(ctx, serverWire, serverConfig, true, opts)
		ready <- wrapResult{conn, err}
	}()
	client, err := streamtls.Wrap(ctx, clientWire, clientConfig, false, opts)
	if err != nil {
		t.Fatal(err)
	}
	server := <-ready
	if server.err != nil {
		t.Fatal(server.err)
	}
	return client, server.conn
}

type fragmentedConn struct {
	net.Conn
}

func (c fragmentedConn) Read(p []byte) (int, error) {
	return c.Conn.Read(p[:min(len(p), 311)])
}

func (c fragmentedConn) Write(p []byte) (int, error) {
	return c.Conn.Write(p[:min(len(p), 541)])
}

func TestFramedStreamHalfClose(t *testing.T) {
	a, b := net.Pipe()
	clientWire, serverWire := fragmentedConn{a}, fragmentedConn{b}
	client, server := wrapPair(t, clientWire, serverWire, streamtls.Options{
		Padding: streamtls.MaxPadding,
		Jitter:  streamtls.MaxJitter,
	})
	if got := client.(interface{ UnderlyingConn() net.Conn }).UnderlyingConn(); got != clientWire {
		t.Fatal("UnderlyingConn did not return the original transport")
	}
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	send := bytes.Repeat([]byte("encrypted payload!"), 4096)
	reply := []byte("reverse direction after receiving FIN")
	done := make(chan error, 1)
	go func() {
		// Start with a small frame, then grow the record buffers in both directions.
		for _, payload := range [][]byte{send[:17], send[17:]} {
			if n, err := client.Write(payload); n != len(payload) || err != nil {
				done <- fmt.Errorf("write %d bytes: %w", n, err)
				return
			}
		}
		if err := client.(halfCloser).CloseWrite(); err != nil {
			done <- err
			return
		}
		if err := client.(halfCloser).CloseWrite(); err != nil {
			done <- err
			return
		}
		if _, err := client.Write([]byte("after FIN")); !errors.Is(err, net.ErrClosed) {
			done <- fmt.Errorf("write after FIN: %v", err)
			return
		}
		got, err := io.ReadAll(client)
		if !bytes.Equal(got, reply) || err != nil {
			done <- fmt.Errorf("read reply %q: %v", got, err)
			return
		}
		done <- nil
	}()

	got, err := io.ReadAll(server)
	if !bytes.Equal(got, send) || err != nil {
		t.Fatalf("read %d bytes, want %d: %v", len(got), len(send), err)
	}
	if _, err := server.Write(reply); err != nil {
		t.Fatal(err)
	}
	if err := server.(halfCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type readAheadConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c readAheadConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func TestWrapRejectsWrongPublicKey(t *testing.T) {
	_, serverConfig := configs(t)
	wrongClient, err := streamtls.ClientConfig(strings.Repeat("0", 64))
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ready := make(chan wrapResult, 1)
	go func() {
		conn, err := streamtls.Wrap(ctx, b, serverConfig, true, streamtls.Options{})
		ready <- wrapResult{conn, err}
	}()
	// Model socket buffering so the synchronous pipe can consume the
	// complete server flight before the client sends its fatal alert.
	clientWire := readAheadConn{a, bufio.NewReaderSize(a, 16*1024)}
	client, err := streamtls.Wrap(ctx, clientWire, wrongClient, false, streamtls.Options{})
	if client != nil || err == nil || !strings.Contains(err.Error(), "pin mismatch") {
		t.Fatalf("wrong pin returned %v, %v", client, err)
	}
	server := <-ready
	if server.conn != nil || server.err == nil {
		t.Fatalf("server accepted rejected handshake: %+v", server)
	}
	if _, err := a.Write([]byte{0}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("failed handshake did not close client transport: %v", err)
	}
}

func TestPeerCloseWithoutFINIsTruncation(t *testing.T) {
	a, b := net.Pipe()
	client, server := wrapPair(t, a, b, streamtls.Options{})
	done := make(chan error, 1)
	send := []byte("authenticated data before truncation")
	go func() {
		_, err := client.Write(send)
		client.Close()
		done <- err
	}()
	got, err := io.ReadAll(server)
	if !bytes.Equal(got, send) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read before truncation = %q, %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCanceledHandshakeClosesTransport(t *testing.T) {
	clientConfig, _ := configs(t)
	a, b := net.Pipe()
	defer b.Close()
	if err := b.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := streamtls.Wrap(ctx, a, clientConfig, false, streamtls.Options{Jitter: streamtls.MaxJitter})
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled handshake returned %v, %v", conn, err)
	}
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer did not observe closed transport: %v", err)
	}
}

func TestReadDeadlinePreservesPartialFrame(t *testing.T) {
	clientConfig, serverConfig := configs(t)
	clientWire, serverWire := net.Pipe()
	defer clientWire.Close()
	defer serverWire.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ready := make(chan wrapResult, 1)
	go func() {
		conn, err := streamtls.Wrap(ctx, serverWire, serverConfig, true, streamtls.Options{})
		ready <- wrapResult{conn, err}
	}()
	client := tls.Client(clientWire, clientConfig)
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	server := <-ready
	if server.err != nil {
		t.Fatal(server.err)
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := server.conn.Read(make([]byte, 5))
		readErr <- err
	}()
	// One frame holds five payload bytes and two padding bytes. Deliver
	// three payload bytes, force a timeout, then deliver the rest.
	if _, err := client.Write([]byte{0, 5, 0, 2, 'h', 'e', 'l'}); err != nil {
		t.Fatal(err)
	}
	if err := server.conn.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	if err := <-readErr; !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("partial-frame read returned %v, want timeout", err)
	}
	if err := server.conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := client.Write([]byte{'l', 'o', 0, 0})
		readErr <- err
	}()
	got := make([]byte, 5)
	if _, err := io.ReadFull(server.conn, got); string(got) != "hello" || err != nil {
		t.Fatalf("read after resetting deadline = %q, %v", got, err)
	}
	if err := <-readErr; err != nil {
		t.Fatal(err)
	}
}

func BenchmarkFramedStream(b *testing.B) {
	for _, tc := range []struct {
		size    int
		padding int
	}{
		{64, 0},
		{64, streamtls.MaxPadding},
		{32 * 1024, 0},
		{32 * 1024, streamtls.MaxPadding},
		{1024 * 1024, 0},
		{1024 * 1024, streamtls.MaxPadding},
	} {
		b.Run(fmt.Sprintf("size=%d/padding=%d", tc.size, tc.padding), func(b *testing.B) {
			a, wire := net.Pipe()
			client, server := wrapPair(b, a, wire, streamtls.Options{Padding: tc.padding})
			payload := make([]byte, tc.size)
			done := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, server)
				done <- err
			}()
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := client.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			if err := client.(halfCloser).CloseWrite(); err != nil {
				b.Fatal(err)
			}
			if err := <-done; err != nil {
				b.Fatal(err)
			}
		})
	}
}

var benchmarkFramedConn net.Conn

func BenchmarkIdleFramedStream(b *testing.B) {
	a, wire := net.Pipe()
	defer a.Close()
	defer wire.Close()
	defer func() { benchmarkFramedConn = nil }()
	b.ReportAllocs()
	for b.Loop() {
		benchmarkFramedConn = streamtls.Frame(a)
	}
}
