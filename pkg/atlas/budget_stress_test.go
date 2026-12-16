//go:build stress

package atlas

import (
	"bytes"
	"io"
	"runtime"
	"testing"
	"time"
)

// Exercise the production limits without changing the engine defaults. Hold
// application reads so the peer cannot return credit until the outage ends.
func TestStressAtlasProductionCaps(t *testing.T) {
	for _, test := range []struct{ network, host string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::1"}} {
		t.Run(test.network, func(t *testing.T) {
			trackResources(t)
			relay := &lossRelay{}
			a, b := networkPair(t, test.network, test.host, relay, nil)
			const records = udpLimit / (64 << 10)
			var senders, receivers []*Stream
			for range records + 1 {
				x, y := streams(t, a, b)
				if err := x.SetDatagramMode(); err != nil {
					t.Fatal(err)
				}
				senders, receivers = append(senders, x), append(receivers, y)
			}
			// Each length prefix reserves a 64 KiB partial datagram. The last
			// prefix must be rejected. All admitted records expire without I/O.
			for _, x := range senders {
				if _, err := x.Write([]byte{0xff, 0xfe}); err != nil {
					t.Fatal(err)
				}
			}
			full := a.Stats()
			if full.UDPQueuedBytes != udpLimit || full.Dropped != 1 {
				t.Fatalf("UDP cap %+v", full)
			}
			waitFor(t, func() bool { return a.Stats().UDPQueuedBytes == 0 })
			if a.Stats().Expired != records {
				t.Fatalf("unexpected expiry %+v", a.Stats())
			}
			for i, x := range senders {
				x.Close()
				receivers[i].Close()
			}

			const users = 1000
			const amount = tcpLimit/users + 1
			var left, right [users]*Stream
			for i := range users {
				left[i], right[i] = streams(t, a, b)
				until := time.Now().Add(60 * time.Second)
				left[i].SetDeadline(until)
				right[i].SetDeadline(until)
			}
			active(t, a, b, true)
			payload := func(i int) []byte { return bytes.Repeat([]byte{byte(i), byte(i >> 8)}, amount/2+1)[:amount] }
			done := make(chan error, 2*users)
			for i := range users {
				go func() {
					_, err := left[i].Write(payload(i))
					if err == nil {
						err = left[i].CloseWrite()
					}
					done <- err
				}()
			}
			waitFor(t, func() bool { return relay.lost.Load() >= 2 })
			relay.offline.Store(true)
			time.Sleep(500 * time.Millisecond)
			relay.offline.Store(false)
			waitFor(t, func() bool { return a.Stats().BufferBytes == tcpLimit })
			snap := a.Stats()
			var atCap runtime.MemStats
			runtime.ReadMemStats(&atCap)
			if snap.BufferPeak != tcpLimit || snap.Backpressure <= full.Backpressure || snap.Retransmits == 0 || snap.Switches < 2 {
				t.Fatalf("no backpressure or fallback %+v", snap)
			}
			for i := range users {
				go func() {
					got, err := io.ReadAll(io.LimitReader(right[i], amount+1))
					if err == nil && !bytes.Equal(got, payload(i)) {
						err = io.ErrUnexpectedEOF
					}
					done <- err
				}()
			}
			for range 2 * users {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			active(t, a, b, true)
			waitFor(t, func() bool { return a.Stats().BufferBytes == 0 })
			for i := range users {
				left[i].Close()
				right[i].Close()
			}
			end := a.Stats()
			if end.BufferPeak != tcpLimit || end.UDPQueuedBytes != 0 || end.UnackedBytes != 0 {
				t.Fatalf("after drain %+v", end)
			}
			t.Logf("streams=%d bytes=%d peakTCP=%d peakUDP=%d heapAtTCPcap=%d packets=%d dropped=%d drained=%d/%d switches=%d", users, amount*users, snap.BufferPeak, full.UDPQueuedBytes, atCap.HeapAlloc, relay.dataPackets.Load(), relay.lost.Load(), end.BufferBytes, end.UDPQueuedBytes, end.Switches)
		})
	}
}
