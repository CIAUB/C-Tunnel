package socks

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"ctunnel/pkg/tcpmss"
)

// RelayTCP forwards both directions, including client bytes buffered during a
// proxy handshake. A clean FIN gives the opposite direction time to drain.
func RelayTCP(client, upstream net.Conn, clientReader io.Reader) {
	relayTCP(client, upstream, clientReader, 30*time.Second)
}

func relayTCP(client, upstream net.Conn, clientReader io.Reader, idle time.Duration) {
	var upstreamReader io.Reader = upstream
	progress := func() uint64 {
		cr, ca, _ := tcpmss.TCPByteCounts(client)
		ur, ua, _ := tcpmss.TCPByteCounts(upstream)
		return cr + ca + ur + ua
	}
	_, _, clientStats := tcpmss.TCPByteCounts(client)
	_, _, upstreamStats := tcpmss.TCPByteCounts(upstream)
	if !clientStats || !upstreamStats {
		var total atomic.Uint64
		clientReader = countedReader{clientReader, &total}
		upstreamReader = countedReader{upstream, &total}
		progress = total.Load
	}

	closeBoth := func() {
		_ = client.Close()
		_ = upstream.Close()
	}
	var finished atomic.Bool
	done := make(chan struct{})
	copyTo := func(dst net.Conn, src io.Reader) {
		_, err := io.Copy(dst, src)
		cw, ok := dst.(interface{ CloseWrite() error })
		clean := err == nil && ok && cw.CloseWrite() == nil
		if !clean {
			closeBoth()
		}
		if finished.Swap(true) {
			close(done)
			return
		}
		if !clean {
			return
		}
		last := progress()
		t := time.NewTicker(idle)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				now := progress()
				if now == last {
					closeBoth()
					return
				}
				last = now
			}
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { copyTo(client, upstreamReader) })
	copyTo(upstream, clientReader)
	wg.Wait()
}

// Only used where socket byte counters are unavailable. Native Linux TCP
// keeps the original readers and io.Copy's kernel-side transfer path.
type countedReader struct {
	io.Reader
	total *atomic.Uint64
}

func (r countedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.total.Add(uint64(n))
	return n, err
}
