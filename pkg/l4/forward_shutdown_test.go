package l4

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestStopForwardClosesActiveCarrier(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := &server{cfg: &Config{Transport: "tcp"}, st: &Stats{}}
			stream, peer := net.Pipe()
			defer stream.Close()
			defer peer.Close()
			s.pool.push(pooledConn{c: stream})
			var listener io.Closer
			var addr net.Addr
			if network == "tcp" {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				listener, addr = l, l.Addr()
				go s.serveTCP(ctx, l, 4321)
			} else {
				l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				listener, addr = l, l.LocalAddr()
				go s.serveUDP(ctx, l, 4321)
			}
			defer listener.Close()
			app, err := net.Dial(network+"4", addr.String())
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			if _, err = app.Write([]byte{42}); err != nil {
				t.Fatal(err)
			}
			peer.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, _, err = readHeader(peer); err != nil {
				t.Fatal(err)
			}
			var b [3]byte
			p := b[:1]
			if network == "udp" {
				p = b[:]
			}
			if _, err = io.ReadFull(peer, p); err != nil || p[len(p)-1] != 42 {
				t.Fatalf("initial payload %v: %v", p, err)
			}
			cancel()
			listener.Close()
			peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err = peer.Read(b[:]); err != io.EOF {
				t.Fatalf("carrier after shutdown: %v, want EOF", err)
			}
		})
	}
}

func TestCanceledClientClosesIdleBackend(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	stream, peer := net.Pipe()
	defer stream.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &client{cfg: &Config{Transport: "tcp", Logf: t.Logf}, st: &Stats{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.serve(ctx, stream, streamTarget{kind: kindTCP, port: listener.Addr().(*net.TCPAddr).Port})
	}()
	backend, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if err := peer.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	backend.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := io.ReadFull(backend, b[:]); err != nil || b[0] != 42 {
		t.Fatalf("initial payload %v: %v", b, err)
	}
	cancel()
	backend.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := backend.Read(b[:]); err != io.EOF {
		t.Fatalf("idle backend after cancellation: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("client relay did not return")
	}
}

func TestStoppedPoolRejectsLateHandshake(t *testing.T) {
	var pool connStack
	ctx, cancel := context.WithCancel(t.Context())
	s := server{}
	cancel()
	s.keepPool(ctx)
	stream, peer := net.Pipe()
	defer stream.Close()
	defer peer.Close()
	if s.pool.push(pooledConn{c: stream}) {
		t.Fatal("stopped pool retained a new connection")
	}
	if !pool.push(pooledConn{c: stream}) {
		t.Fatal("fresh pool rejected a connection")
	}
	pool.close()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("pool shutdown: %v", err)
	}
}

func TestStoppedPoolClosesReturningPingBatch(t *testing.T) {
	var pool connStack
	stream, peer := net.Pipe()
	defer stream.Close()
	defer peer.Close()
	pool.close()
	pool.putUnder([]pooledConn{{c: stream}})
	if pool.len() != 0 {
		t.Fatal("stopped pool retained a pinged connection")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("returned ping connection: %v, want EOF", err)
	}
}

func TestKCPAbortReleasesBlockedWriter(t *testing.T) {
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	carrier, err := dialKCP(&Config{Transport: "udp", Token: testToken}, sink.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer abortCarrier(carrier)
	framed := carrier.(*managedKCPConn).Conn.(*kcpConn)
	framed.SetWindowSize(1, 1)
	wrote := make(chan error, 1)
	go func() {
		_, err := carrier.Write(make([]byte, 1<<20))
		wrote <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for framed.wmu.TryLock() {
		framed.wmu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("writer did not enter the framed connection")
		}
		time.Sleep(time.Millisecond)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		abortCarrier(carrier)
	}()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("abort waited on the blocked writer")
	}
	if err := <-wrote; err == nil {
		t.Fatal("a closed carrier accepted the entire write")
	}
	select {
	case <-framed.done:
	default:
		t.Fatal("keepalive did not stop")
	}
}

// An idle pooled KCP worker can be blocked reading the next target. Graceful
// Close lingers to deliver FIN, but cancellation must release the idle reader.
func TestCanceledKCPPoolReturnsBeforeLinger(t *testing.T) {
	port := freePort(t)
	listener := Config{Role: "iran", Port: port, Transport: "udp", Token: testToken,
		Forwards: []Forward{{Listen: freePort(t), Target: 1}}}
	runTestTunnelEnd(t, listener, "listening")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dialer := Config{Role: "kharej", RemoteIP: "127.0.0.1", Port: port, Transport: "udp", Token: testToken, Pool: 2}
	var stats Stats
	done := make(chan error, 1)
	go func() { done <- Run(ctx, dialer, &stats) }()
	deadline := time.Now().Add(6 * time.Second)
	for stats.Links.Load() < 2 {
		select {
		case err := <-done:
			t.Fatalf("dialer exited before pool was ready: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("idle KCP pool did not come up")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(kcpLinger / 2):
		t.Fatal("canceled idle KCP pool waited for linger")
	}
}
