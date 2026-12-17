package atlas

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func pair(t *testing.T, network, host string) (*Session, *Session) {
	t.Helper()
	return networkPair(t, network, host, nil, nil)
}

func networkPair(t *testing.T, network, host string, relay *lossRelay, gate *ackGate) (*Session, *Session) {
	t.Helper()
	l, err := net.Listen(network, net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dial, err := net.Dial(network, l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	listen := func(port int) *net.UDPConn {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	key := bytes.Repeat([]byte{7}, 32)
	server, client := listen(l.Addr().(*net.TCPAddr).Port), listen(0)
	if relay != nil {
		forwarder := server
		server = listen(0)
		relay.serve(t, forwarder, server, client)
	}
	a, err := New(c, false, server, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	if gate != nil {
		gate.Conn = dial
		dial = gate
	}
	b, err := New(dial, true, client, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return a, b
}

func streams(t *testing.T, a, b *Session) (*Stream, *Stream) {
	t.Helper()
	x, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	y, err := b.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	x.SetDeadline(time.Now().Add(5 * time.Second))
	y.SetDeadline(time.Now().Add(5 * time.Second))
	return x.(*Stream), y.(*Stream)
}

func active(t *testing.T, a, b *Session, want bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a.Stats().UDPActive == want && b.Stats().UDPActive == want {
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatalf("want UDP=%t, got %+v/%+v", want, a.Stats(), b.Stats())
}

func TestHalfCloseAcrossSwitch(t *testing.T) {
	a, b := pair(t, "tcp4", "127.0.0.1")
	x, y := streams(t, a, b)
	defer x.Close()
	defer y.Close()
	active(t, a, b, true)
	payload := bytes.Repeat([]byte("abcd"), 128<<10)
	sent := make(chan error, 1)
	go func() {
		_, err := x.Write(payload)
		if err == nil {
			err = x.CloseWrite()
		}
		sent <- err
	}()
	first := make([]byte, 2048)
	if _, err := io.ReadFull(y, first); err != nil {
		t.Fatal(err)
	}
	b.SetUDPEnabled(false)
	rest, err := io.ReadAll(y)
	if err != nil || !bytes.Equal(append(first, rest...), payload) {
		t.Fatalf("received %d bytes: %v", len(rest)+len(first), err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	active(t, a, b, false)
	b.SetUDPEnabled(true)
	active(t, a, b, true)
	if _, err := y.Write([]byte("ack")); err != nil {
		t.Fatal(err)
	}
	if err := y.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if p, err := io.ReadAll(x); err != nil || string(p) != "ack" {
		t.Fatalf("reply %q, err=%v", p, err)
	}
	if a.Stats().Switches < 3 || b.Stats().Switches < 3 {
		t.Fatal("missing switch")
	}
}

func TestDatagramsBeforeNegotiation(t *testing.T) {
	a, b := pair(t, "tcp6", "::1")
	x, y := streams(t, a, b)
	defer x.Close()
	defer y.Close()
	active(t, a, b, true)
	if _, err := x.Write([]byte("target")); err != nil {
		t.Fatal(err)
	}
	if err := x.SetDatagramMode(); err != nil {
		t.Fatal(err)
	}
	packets := []byte{0, 3, 1, 2, 3, 0, 0, 0, 1, 7}
	if _, err := x.Write(packets); err != nil {
		t.Fatal(err)
	}
	var header [6]byte
	if _, err := io.ReadFull(y, header[:]); err != nil || string(header[:]) != "target" {
		t.Fatalf("%q %v", header, err)
	}
	if err := y.SetDatagramMode(); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(packets))
	if _, err := io.ReadFull(y, got); err != nil || !bytes.Equal(packets, got) {
		t.Fatalf("data=%v err=%v", got, err)
	}
}

func TestDeadlinesAndBackpressure(t *testing.T) {
	a, b := pair(t, "tcp4", "127.0.0.1")
	x, y := streams(t, a, b)
	defer x.Close()
	defer y.Close()
	x.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := x.Write(make([]byte, 2<<20))
	if n == 0 || n >= 2<<20 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write %d: %v", n, err)
	}
	finished := make(chan error, 1)
	go func() { _, err := x.Read(make([]byte, 1)); finished <- err }()
	x.SetReadDeadline(time.Now().Add(-time.Second))
	if err := <-finished; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	x.SetDeadline(time.Time{})
	if _, err := io.CopyN(io.Discard, y, int64(n)); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Write([]byte("resumed")); err != nil {
		t.Fatal(err)
	}
}

func TestSetupAndQueuedDatagrams(t *testing.T) {
	a, b := pair(t, "tcp4", "127.0.0.1")
	x, y := streams(t, a, b)
	defer x.Close()
	defer y.Close()
	active(t, a, b, true)
	if err := x.WriteDatagram([]byte("early")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return b.Stats().UDPQueuedBytes == 7 })
	if _, err := x.WriteSetup([]byte("target")); err != nil {
		t.Fatal(err)
	}
	var header [6]byte
	if _, err := io.ReadFull(y, header[:]); err != nil || string(header[:]) != "target" {
		t.Fatalf("header %q %v", header, err)
	}
	if err := y.SetDatagramMode(); err != nil {
		t.Fatal(err)
	}
	var d [7]byte
	if _, err := io.ReadFull(y, d[:]); err != nil || string(d[:]) != "\x00\x05early" {
		t.Fatalf("datagram %q %v", d, err)
	}
	if got := a.Stats(); got.TCPBytes != 6 || got.UDPBytes != 7 {
		t.Fatalf("wrong path %+v", got)
	}
	if err := x.SetDatagramMode(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Write([]byte{0, 3, 7}); err != nil {
		t.Fatal(err)
	}
	if err := x.WriteDatagram([]byte("stale")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return b.Stats().Expired > 0 && a.Stats().Expired > 0 })
	if a.Stats().UDPQueuedBytes+b.Stats().UDPQueuedBytes != 0 {
		t.Fatal("expired UDP retained budget")
	}
	if _, err := x.Write([]byte{8, 9, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(y, d[:3]); err != nil || !bytes.Equal(d[:3], []byte{0, 1, 1}) {
		t.Fatalf("expired frame corrupted next record: %v %v", d, err)
	}
}

// The send queue owns only local waiting time. A slow link must not spend
// the receiver's budget, and even an idle writer must release stale data.
func TestDatagramQueueAge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Session{udpLimit: udpLimit, streams: make(map[uint32]*Stream)}
		tx, rx := s.addStream(1), s.addStream(2)
		if err := rx.SetDatagramMode(); err != nil {
			t.Fatal(err)
		}
		if err := tx.WriteDatagram([]byte("live")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(140 * time.Millisecond) // local writer stall
		r := s.queue[0].packet.consume()
		if r == nil || s.Stats().UDPQueuedBytes != 0 {
			t.Fatal("short stall expired the packet or retained its credit")
		}
		time.Sleep(125 * time.Millisecond) // one way at 250 ms RTT
		rx.receiveDatagram(frame{body: r.body, charge: r})
		time.Sleep(125 * time.Millisecond)
		rx.SetReadDeadline(time.Now().Add(time.Millisecond))
		var buf [6]byte
		if _, err := io.ReadFull(rx, buf[:]); err != nil || string(buf[:]) != "\x00\x04live" {
			t.Fatalf("arrival did not start a fresh receive budget: %x, %v", buf, err)
		}

		if err := tx.WriteDatagram([]byte("stale")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(250 * time.Millisecond)
		tx.expireMessages(time.Now())
		if got := s.Stats(); got.UDPQueuedBytes != 0 || got.Expired != 1 {
			t.Fatalf("stale datagram retained: %+v", got)
		}
		if s.queue[1].packet.consume() != nil || s.Stats().Expired != 1 {
			t.Fatal("late dequeue must neither send nor expire the packet twice")
		}
	})
}

func TestPacketWindow(t *testing.T) {
	var w packetWindow
	if w.accept(0) || !w.accept(2) || !w.accept(1) || w.accept(2) || !w.accept(4097) || w.accept(1) || w.accept(4097) {
		t.Fatal("packet replay or reorder mishandled")
	}
}

func TestDirectionalAuthentication(t *testing.T) {
	a, b := trafficKeys(bytes.Repeat([]byte{1}, 32))
	nonce := make([]byte, a.NonceSize())
	wire := a.Seal(nil, nonce, []byte("payload"), nil)
	if _, err := b.Open(nil, nonce, wire, nil); err == nil {
		t.Fatal("reflected packet accepted")
	}
	wire[0] ^= 1
	if _, err := a.Open(nil, nonce, wire, nil); err == nil {
		t.Fatal("modified packet accepted")
	}
}

// TCP delivers receipts in order. Stalling its writer past the repair timer
// forces a duplicate copy even though UDP delivered the original range.
type ackGate struct {
	net.Conn
	pause   atomic.Bool
	blocked atomic.Bool
	resume  chan struct{}
}

func (g *ackGate) Write(p []byte) (int, error) {
	if g.pause.Load() {
		g.blocked.Store(true)
		<-g.resume
	}
	return g.Conn.Write(p)
}

func TestDelayedReceiptDoesNotDuplicateBytes(t *testing.T) {
	gate := &ackGate{resume: make(chan struct{})}
	a, b := networkPair(t, "tcp4", "127.0.0.1", nil, gate)
	t.Cleanup(func() {
		if gate.pause.Swap(false) {
			close(gate.resume)
		}
	})
	x, y := streams(t, a, b)
	defer x.Close()
	defer y.Close()
	active(t, a, b, true)
	waitFor(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return x.ready })
	gate.pause.Store(true)
	if _, err := x.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	var p [3]byte
	if _, err := io.ReadFull(y, p[:1]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return a.Stats().Retransmits == 1 })
	if v := a.Stats(); v.BufferBytes != 3 || v.BufferPeak != 3 {
		t.Fatalf("double charged repair: %+v", v)
	}
	gate.pause.Store(false)
	close(gate.resume)
	if _, err := x.WriteSetup([]byte("d")); err != nil {
		t.Fatal(err)
	}
	if err := x.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(y)
	if err != nil || p[0] != 'a' || string(rest) != "bcd" {
		t.Fatalf("duplicate or gap %q %v", rest, err)
	}
	waitFor(t, func() bool { return a.Stats().BufferBytes == 0 })
}
