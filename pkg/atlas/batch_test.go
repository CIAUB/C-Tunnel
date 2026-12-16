package atlas

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// Burst data can be returned together, but a hole or partial read must not
// grant credit for unread bytes.
func TestCoalesceOrderedFrames(t *testing.T) {
	a, b := pair(t, "tcp4", "127.0.0.1")
	x, y := streams(t, a, b)
	defer x.Close()
	defer y.Close()
	for i := range 8 {
		p := bytes.Repeat([]byte{byte(i)}, maxPayload)
		if _, err := x.WriteSetup(p); err != nil {
			t.Fatal(err)
		}
		clear(p)
	}
	waitFor(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return y.rxUsed == 8*maxPayload })
	p := make([]byte, 8*maxPayload)
	n, err := y.Read(p[:len(p)-1])
	if n != len(p)-1 || err != nil {
		t.Fatalf("read %d of %d: %v", n, len(p)-1, err)
	}
	waitFor(t, func() bool { return a.Stats().BufferBytes == maxPayload })
	if _, err = io.ReadFull(y, p[n:]); err != nil {
		t.Fatal(err)
	}
	for i, c := range p {
		if c != byte(i/maxPayload) {
			t.Fatalf("offset %d: %d", i, c)
		}
	}
	waitFor(t, func() bool { return a.Stats().BufferBytes == 0 })
}

func TestCloseWithPartialCredit(t *testing.T) {
	a, b := pair(t, "tcp4", "127.0.0.1")
	x, y := streams(t, a, b)
	defer y.Close()
	for i := range 2 {
		if _, err := x.WriteSetup([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.ReadFull(y, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return a.Stats().BufferBytes == 1 })
	a.Close()
	x.Close()
}

// Simulate the kernel accepting a prefix and rejecting the rest. The fallback
// must send the unsent suffix exactly once.
type partialBatch struct{ batchConn }

func (partialBatch) WriteBatch(m []ipv4.Message, _ int) (int, error) { return 1, io.ErrShortWrite }

func TestPacketBatchBoundaries(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		for _, mode := range []string{"offload", "batch", "single", "partial"} {
			t.Run(host+"/"+mode, func(t *testing.T) {
				socket := func() *net.UDPConn {
					c, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
					if e != nil {
						t.Fatal(e)
					}
					t.Cleanup(func() { c.Close() })
					c.SetDeadline(time.Now().Add(2 * time.Second))
					return c
				}
				tx, rx := newPackets(socket()), newPackets(socket())
				start := 0
				tx.noGSO = mode != "offload"
				switch mode {
				case "offload":
					rx.enableGRO()
				case "partial":
					tx.multi = partialBatch{}
					start = 1
				case "single":
					tx.multi = nil
					rx.multi = nil
				}
				sizes := []int{1193, 1193, 1193, 98, 720, 720, 720, 720, 63}
				for i, n := range sizes {
					tx.msg[i].Buffers[0] = bytes.Repeat([]byte{byte(i)}, n)
				}
				dest := rx.conn.LocalAddr().(*net.UDPAddr).AddrPort()
				if got := tx.write(len(sizes), dest); got != 0 {
					t.Fatalf("lost %d", got)
				}
				for start < len(sizes) {
					n, e := rx.read()
					if e != nil {
						t.Fatal(e)
					}
					for i := range n {
						if start >= len(sizes) || rx.source(i) != tx.conn.LocalAddr().(*net.UDPAddr).AddrPort() || !bytes.Equal(rx.msg[i].Buffers[0][:rx.msg[i].N], tx.msg[start].Buffers[0]) {
							t.Fatalf("incorrect packet at index %d", start)
						}
						start++
					}
				}
			})
		}
	}
}

func TestSessionCreditWakesStandbyWriters(t *testing.T) {
	a, b := pair(t, "tcp4", "127.0.0.1")
	a.SetUDPEnabled(false)
	b.SetUDPEnabled(false)
	a.mu.Lock()
	a.txLimit = window
	a.mu.Unlock()
	x, y := streams(t, a, b)
	if _, err := x.Write(make([]byte, window)); err != nil {
		t.Fatal(err)
	}
	const count = initialFlight + 2
	done := make(chan error, count)
	for range count {
		w, _ := streams(t, a, b)
		go func() { _, err := w.Write([]byte{1}); done <- err }()
	}
	waitFor(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.waiting) == count })
	if _, err := io.ReadFull(y, make([]byte, window)); err != nil {
		t.Fatal(err)
	}
	limit := time.After(2 * time.Second)
	for i := range count {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-limit:
			t.Fatalf("%d of %d writers resumed", i, count)
		}
	}
}

// V1 OPEN offsets were zero. Validate the returned control frames, including
// the last complete offset, for both legacy and negotiated sessions.
func TestCreditCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name         string
		offer, reply uint64
		offsets      []uint64
	}{
		{"legacy", 0, 0, []uint64{3, 6, 9}},
		{"unknown", 2, 0, []uint64{3, 6, 9}},
		{"negotiated", cumulativeCredit, cumulativeCredit, []uint64{9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{remote: 1, streams: make(map[uint32]*Stream), accept: make(chan *Stream, 1)}
			s.handle(frame{op: openStream, id: 1, off: tc.offer}, false)
			c, err := s.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			for i := range 3 {
				s.handle(frame{op: data, id: 1, off: uint64(i * 3), body: []byte("abc")}, false)
			}
			b := make([]byte, 9)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "abcabcabc" {
				t.Fatalf("payload: %q, %v", b, err)
			}
			if len(s.queue) != 1+len(tc.offsets) || s.queue[0].op != opened || s.queue[0].off != tc.reply {
				t.Fatalf("control frames: %v", s.queue)
			}
			for i, off := range tc.offsets {
				if f := s.queue[1+i]; f.op != credit || f.off != off {
					t.Fatalf("credit at %d: %+v", i, f)
				}
			}
		})
	}
}
