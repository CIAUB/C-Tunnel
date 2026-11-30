package l4

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestDatagramBatchReusesPayloadStorage(t *testing.T) {
	q := newDatagramBatch(1)
	defer q.close()
	pkt := make([]byte, 256)
	out := make([]byte, 0, len(pkt)+2)
	allocs := testing.AllocsPerRun(100, func() {
		q.push(pkt)
		out, _, _ = q.take(out, udpBatchLimit)
	})
	if allocs != 0 {
		t.Fatalf("push and take allocated %g times per packet, want 0", allocs)
	}
}

func TestDatagramBatchOwnsQueuedPayload(t *testing.T) {
	q := newDatagramBatch(1)
	defer q.close()
	pkt := []byte{1, 2}
	q.push(pkt)
	pkt[0] = 3
	q.push(pkt)
	pkt[0] = 4
	first, payload, ok := q.take(nil, 1)
	if !ok || payload != 2 || !bytes.Equal(first, []byte{0, 2, 3, 2}) {
		t.Fatalf("first take = (%v, %d, %v)", first, payload, ok)
	}
	q.push(pkt[:1])
	q.push(nil)
	second, payload, ok := q.take(nil, udpBatchLimit)
	if !ok || payload != 0 || !bytes.Equal(second, []byte{0, 0}) {
		t.Fatalf("second take = (%v, %d, %v)", second, payload, ok)
	}
	if !bytes.Equal(first, []byte{0, 2, 3, 2}) {
		t.Fatalf("first batch changed during reuse: %v", first)
	}
}

func TestDatagramBatchDoesNotRetainLargePackets(t *testing.T) {
	q := newDatagramBatch(1)
	defer q.close()
	pkt := bytes.Repeat([]byte{0x3f}, udpReuseMaxSize+1)
	if !q.push(pkt) {
		t.Fatal("push rejected valid large packet")
	}
	pkt[0] = 0
	out, payload, ok := q.take(nil, udpBatchLimit)
	if !ok || payload != len(pkt) || len(out) != len(pkt)+2 || out[2] != 0x3f || !bytes.Equal(out[3:], pkt[1:]) {
		t.Fatal("large packet changed while queued")
	}
	if q.spareCount != 0 {
		t.Fatal("large packet retained for reuse")
	}
}

func TestDatagramBatchConcurrentPushTakeAndClose(t *testing.T) {
	q := newDatagramBatch(1)
	defer q.close()
	results := make(chan []byte, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			out, _, ok := q.take(nil, udpBatchLimit)
			if !ok {
				return
			}
			results <- out
		}
	}()
	pkt := make([]byte, 1)
	for i := range 100 {
		pkt[0] = byte(i)
		if !q.push(pkt) {
			t.Fatalf("push %d returned false", i)
		}
		pkt[0] = 255
		select {
		case out := <-results:
			if !bytes.Equal(out, []byte{0, 1, byte(i)}) {
				t.Fatalf("take %d = %v", i, out)
			}
		case <-time.After(time.Second):
			t.Fatal("take did not wake after push")
		}
	}
	q.close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("take did not wake after close")
	}
	if q.push(pkt) {
		t.Fatal("push succeeded after close")
	}
}

func BenchmarkDatagramBatch(b *testing.B) {
	for _, size := range []int{64, 256, 1200} {
		for _, burst := range []int{1, 8} {
			b.Run(fmt.Sprintf("%dB/%dPackets", size, burst), func(b *testing.B) {
				q := newDatagramBatch(udpQueueCap)
				defer q.close()
				pkt := make([]byte, size)
				out := make([]byte, 0, burst*(size+2))
				b.ReportAllocs()
				b.SetBytes(int64(size * burst))
				for b.Loop() {
					for range burst {
						q.push(pkt)
					}
					out, _, _ = q.take(out, udpBatchLimit)
				}
			})
		}
	}
}
