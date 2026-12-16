package atlas

import (
	"bytes"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This relay only carries encrypted traffic between the two loopback sockets.
// Every tenth data packet is lost. During the outage even probes are lost.
type lossRelay struct {
	offline           atomic.Bool
	dataPackets, lost atomic.Int64
}

func (r *lossRelay) serve(t *testing.T, relay, a, b *net.UDPConn) {
	t.Helper()
	left, right := a.LocalAddr().(*net.UDPAddr).AddrPort(), b.LocalAddr().(*net.UDPAddr).AddrPort()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			var buf [1200]byte
			n, src, err := relay.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if r.offline.Load() {
				continue
			}
			dst := left
			if src == left {
				dst = right
			} else if src != right {
				continue
			}
			if n > headerSize+24 && r.dataPackets.Add(1)%10 == 0 {
				r.lost.Add(1)
				continue
			}
			wg.Add(1)
			time.AfterFunc(125*time.Millisecond, func() {
				defer wg.Done()
				if !r.offline.Load() {
					_, _ = relay.WriteToUDPAddrPort(buf[:n], dst)
				}
			})
		}
	}()
	t.Cleanup(func() { relay.Close(); wg.Wait() })
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition timed out")
		}
		time.Sleep(time.Millisecond * 5)
	}
}

func trackResources(t *testing.T) {
	t.Helper()
	snapshot := func() (int, int, uint64) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			return runtime.NumGoroutine(), -1, m.HeapAlloc
		}
		return runtime.NumGoroutine(), len(fds), m.HeapAlloc
	}
	g, f, h := snapshot()
	t.Cleanup(func() {
		g2, f2, h2 := snapshot()
		for i := 0; i < 20 && (g2 > g || f2 > f); i++ {
			time.Sleep(50 * time.Millisecond)
			g2, f2, h2 = snapshot()
		}
		t.Logf("goroutines=%d/%d fd=%d/%d heap=%d/%d", g, g2, f, f2, h, h2)
		if g2 > g || f2 > f {
			t.Error("resources did not settle")
		}
	})
}

func TestBudgetLossAndOutage(t *testing.T) {
	for _, test := range []struct{ network, host string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::1"}} {
		t.Run(test.network, func(t *testing.T) {
			trackResources(t)
			relay := &lossRelay{}
			a, b := networkPair(t, test.network, test.host, relay, nil)
			const budget = 19 * maxPayload
			for _, s := range []*Session{a, b} {
				s.mu.Lock()
				s.txLimit, s.udpLimit = budget, 4096
				s.mu.Unlock()
			}
			x, y := streams(t, a, b)
			z, w := streams(t, a, b)
			u, v := streams(t, a, b)
			u2, v2 := streams(t, a, b)
			defer v2.Close()
			for _, st := range []*Stream{u, v, u2, v2} {
				if err := st.SetDatagramMode(); err != nil {
					t.Fatal(err)
				}
			}
			active(t, a, b, true)
			// Reserve one entire UDP budget using a split write. The next flow
			// drops exactly one record and keeps its framing for later writes.
			if _, err := u.Write([]byte{15, 254}); err != nil {
				t.Fatal(err)
			}
			if _, err := u2.Write([]byte{0, 1, 1}); err != nil {
				t.Fatal(err)
			}
			if got := a.Stats(); got.UDPQueuedBytes != 4096 || got.Dropped == 0 {
				t.Fatalf("UDP cap %+v", got)
			}
			u.Close()
			if a.Stats().UDPQueuedBytes != 0 {
				t.Fatal("UDP credit retained on close")
			}
			if _, err := u2.Write([]byte{0, 1, 2}); err != nil {
				t.Fatal(err)
			}
			var record [3]byte
			if _, err := io.ReadFull(v2, record[:]); err != nil || record != [3]byte{0, 1, 2} {
				t.Fatalf("record=%v err=%v", record, err)
			}
			payload := bytes.Repeat([]byte("12345678"), 8192)
			done := make(chan error, 2)
			for _, st := range []*Stream{x, z} {
				go func() {
					_, err := st.Write(payload)
					if err == nil {
						err = st.CloseWrite()
					}
					done <- err
				}()
			}
			// One datagram and 19 byte ranges saturate the budget. Let the
			// 17 delivered ranges be acknowledged before cutting the path.
			waitFor(t, func() bool {
				a.mu.Lock()
				defer a.mu.Unlock()
				return a.stats.BufferBytes == budget && relay.lost.Load() == 2 && a.flight <= 2
			})
			relay.offline.Store(true)
			time.Sleep(500 * time.Millisecond)
			if a.Stats().UDPActive || b.Stats().UDPActive {
				t.Fatalf("no automatic fallback: %+v %+v", a.Stats(), b.Stats())
			}
			relay.offline.Store(false)
			if got := a.Stats(); got.Retransmits == 0 || got.BufferPeak != budget || got.UnackedBytes != budget || got.Backpressure == 0 {
				t.Fatalf("budget %+v", got)
			}
			read := make(chan error, 2)
			for _, st := range []*Stream{y, w} {
				go func() {
					p, err := io.ReadAll(st)
					if err == nil && !bytes.Equal(p, payload) {
						err = io.ErrUnexpectedEOF
					}
					read <- err
				}()
			}
			for range 2 {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if err := <-read; err != nil {
					t.Fatal(err)
				}
			}
			active(t, a, b, true)
			waitFor(t, func() bool { return a.Stats().BufferBytes == 0 })
			for _, st := range []*Stream{x, y, z, w, v, u2, v2} {
				st.Close()
			}
			if got := a.Stats(); got.BufferPeak > budget || got.UnackedBytes != 0 || got.UDPQueuedBytes != 0 {
				t.Fatalf("retained credits: %+v", got)
			}
			t.Logf("data=%d dropped=%d RTT=250ms outage=500ms %+v", relay.dataPackets.Load(), relay.lost.Load(), a.Stats())
		})
	}
}

func TestThousandOpenStreams(t *testing.T) {
	trackResources(t)
	a, b := pair(t, "tcp4", "127.0.0.1")
	active(t, a, b, true)
	var left, right []*Stream
	for range 1000 {
		x, y := streams(t, a, b)
		x.SetDeadline(time.Now().Add(25 * time.Second))
		y.SetDeadline(time.Now().Add(25 * time.Second))
		left = append(left, x)
		right = append(right, y)
	}
	written := make(chan error, len(left))
	for i, x := range left {
		go func() {
			_, err := x.Write([]byte{byte(i), byte(i >> 8)})
			written <- err
		}()
	}
	for range left {
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}
	for i, y := range right {
		var p [2]byte
		if _, err := io.ReadFull(y, p[:]); err != nil || p != [2]byte{byte(i), byte(i >> 8)} {
			t.Fatalf("stream %d: %v %v", i, p, err)
		}
		y.Close()
		left[i].Close()
	}
	waitFor(t, func() bool { return a.Stats().BufferBytes == 0 })
}

func TestControlChannelBackpressure(t *testing.T) {
	gate := &ackGate{resume: make(chan struct{})}
	a, b := networkPair(t, "tcp4", "127.0.0.1", nil, gate)
	t.Cleanup(func() {
		if gate.pause.Swap(false) {
			close(gate.resume)
		}
	})
	var writers []*Stream
	for range queueHighWater/maxFrames + 2 {
		x, y := streams(t, a, b)
		defer x.Close()
		defer y.Close()
		writers = append(writers, y)
	}
	gate.pause.Store(true)
	// Let the writer take its first batch before measuring queue occupancy.
	if _, err := writers[0].WriteSetup([]byte{0}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, gate.blocked.Load)
	var blocked bool
	for _, st := range writers[1:] {
		st.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		for range maxFrames {
			if _, err := st.WriteSetup([]byte{1}); err != nil {
				if err != os.ErrDeadlineExceeded {
					t.Fatal(err)
				}
				blocked = true
				break
			}
		}
		if blocked {
			break
		}
	}
	if !blocked || b.Stats().Backpressure == 0 {
		t.Fatal("blocked TLS writer did not limit admission")
	}
	if _, err := b.OpenStream(); err == nil {
		t.Fatal("opened new stream with full control queue")
	}
	gate.pause.Store(false)
	close(gate.resume)
	last := writers[len(writers)-1]
	last.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := last.WriteSetup([]byte{2}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.queue) == 0 })
}
