//go:build linux

package l4

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

func openFDCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func settleRuntime() {
	for range 3 {
		runtime.GC()
		time.Sleep(15 * time.Millisecond)
	}
}

func readCPURusageMS() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	u := time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond
	s := time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
	return float64(u+s) / float64(time.Millisecond)
}

func readRuntimeCPUSeconds() (total, gc float64) {
	samples := []metrics.Sample{
		{Name: "/cpu/classes/total:cpu-seconds"},
		{Name: "/cpu/classes/gc/total:cpu-seconds"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64 {
		total = samples[0].Value.Float64()
	}
	if samples[1].Value.Kind() == metrics.KindFloat64 {
		gc = samples[1].Value.Float64()
	}
	return total, gc
}

type emfileListener struct {
	attempts atomic.Int64
	done     chan struct{}
	once     sync.Once
}

func (l *emfileListener) Accept() (net.Conn, error) {
	l.attempts.Add(1)
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
}

func (l *emfileListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *emfileListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

type zeroNilConn struct {
	net.Conn
}

func (zeroNilConn) Read([]byte) (int, error)         { return 0, nil }
func (zeroNilConn) Write(p []byte) (int, error)      { return len(p), nil }
func (zeroNilConn) Close() error                     { return nil }
func (zeroNilConn) SetReadDeadline(time.Time) error  { return nil }
func (zeroNilConn) SetWriteDeadline(time.Time) error { return nil }
func (zeroNilConn) SetDeadline(time.Time) error      { return nil }
func (zeroNilConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (zeroNilConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }

func startL4PairMode(t *testing.T, transport string, direct bool, target int, pool, conns int) (fwd int, stop func()) {
	t.Helper()
	tunPort, fwdPort := freePort(t), freePort(t)
	for fwdPort == tunPort {
		fwdPort = freePort(t)
	}
	iran := Config{
		Role:      "iran",
		Transport: transport,
		Direct:    direct,
		Port:      tunPort,
		Token:     testToken,
		Forwards:  []Forward{{Listen: fwdPort, Target: target}},
		Profile:   catalog.ProfileEco,
		Pool:      pool,
		Conns:     conns,
	}
	kharej := Config{
		Role:      "kharej",
		Transport: transport,
		Direct:    direct,
		Port:      tunPort,
		Token:     testToken,
		Profile:   catalog.ProfileEco,
		Pool:      pool,
		Conns:     conns,
	}
	if direct {
		iran.RemoteIP = "127.0.0.1"
	} else {
		kharej.RemoteIP = "127.0.0.1"
	}

	ctx, cancel := context.WithCancel(context.Background())
	listenerReady := make(chan struct{})
	var readyOnce sync.Once
	st := &Stats{}
	var wg sync.WaitGroup
	wg.Add(2)
	if direct {
		kharej.OnReady = func() { readyOnce.Do(func() { close(listenerReady) }) }
		go func() { defer wg.Done(); _ = Run(ctx, kharej, nil) }()
	} else {
		iran.OnReady = func() { readyOnce.Do(func() { close(listenerReady) }) }
		go func() { defer wg.Done(); _ = Run(ctx, iran, st) }()
	}
	select {
	case <-listenerReady:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("%s direct=%v listener not ready", transport, direct)
	}
	if direct {
		go func() { defer wg.Done(); _ = Run(ctx, iran, st) }()
	} else {
		go func() { defer wg.Done(); _ = Run(ctx, kharej, nil) }()
	}

	deadline := time.Now().Add(5 * time.Second)
	for st.Links.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st.Links.Load() == 0 {
		cancel()
		wg.Wait()
		t.Fatalf("%s direct=%v did not establish link", transport, direct)
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	t.Cleanup(stop)
	return fwdPort, stop
}

func TestL4TCPAcceptErrorNoCPUSpin(t *testing.T) {
	settleRuntime()
	gBefore := runtime.NumGoroutine()
	fdBefore := openFDCount(t)

	ln := &emfileListener{done: make(chan struct{})}
	s := &server{
		cfg:    &Config{Role: "iran", Transport: "tcp", Token: testToken, Logf: func(string, ...any) {}},
		st:     &Stats{},
		ready:  make(chan struct{}),
		refill: make(chan struct{}, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	cpuStart := readCPURusageMS()
	go func() {
		defer close(done)
		s.serveTCP(ctx, ln, 443)
	}()
	time.Sleep(300 * time.Millisecond)
	cpuMS := readCPURusageMS() - cpuStart

	cancel()
	_ = ln.Close()
	<-done
	settleRuntime()

	gAfter := runtime.NumGoroutine()
	fdAfter := openFDCount(t)
	attempts := ln.attempts.Load()
	t.Logf("AcceptEMFILE cpu=%.2fms attempts=%d goroutines=%d->%d (delta=%+d) fds=%d->%d (delta=%+d)",
		cpuMS, attempts, gBefore, gAfter, gAfter-gBefore, fdBefore, fdAfter, fdAfter-fdBefore)

	if cpuMS >= 50.0 {
		t.Fatalf("EMFILE accept loop spun CPU: %.2fms over 300ms", cpuMS)
	}
	if attempts > 12 {
		t.Fatalf("EMFILE accept loop was not backed off: %d attempts in 300ms", attempts)
	}
	if gAfter-gBefore > 0 {
		t.Fatalf("goroutine leak: delta=%+d (%d -> %d)", gAfter-gBefore, gBefore, gAfter)
	}
	if fdAfter-fdBefore > 0 {
		t.Fatalf("FD leak: delta=%+d (%d -> %d)", fdAfter-fdBefore, fdBefore, fdAfter)
	}
}

func TestL4TCPHalfCloseAndRSTNoLeak(t *testing.T) {
	origHalfClose := halfCloseIdle
	halfCloseIdle = 200 * time.Millisecond

	// 1. Verify copyCounted guards against pathological (0, nil) spin.
	var zeroCount atomic.Int64
	startZero := time.Now()
	err := copyCounted(zeroNilConn{}, zeroNilConn{}, &zeroCount, nil, false)
	if err != io.ErrNoProgress {
		halfCloseIdle = origHalfClose
		t.Fatalf("copyCounted zero-read err=%v, want io.ErrNoProgress", err)
	}
	if elapsed := time.Since(startZero); elapsed > 200*time.Millisecond {
		halfCloseIdle = origHalfClose
		t.Fatalf("copyCounted zero-read took %v", elapsed)
	}

	// 2. Verify halfCloseIdle is NOT overwritten back to streamIdle (10m) when
	// peer b trickles data after side a has half-closed.
	aClient, aPipe := tcpPair(t)
	bPipe, bServer := tcpPair(t)
	var ab, ba atomic.Int64
	pipeDone := make(chan struct{})
	pipeStart := time.Now()
	go func() {
		defer close(pipeDone)
		pipe(context.Background(), aPipe, bPipe, &ab, &ba, nil, nil, false)
	}()
	_ = aClient.CloseWrite()
	// Send trickle bytes from bServer while keeping bServer open forever (no FIN).
	go func() {
		for range 3 {
			time.Sleep(50 * time.Millisecond)
			if _, werr := bServer.Write([]byte("x")); werr != nil {
				return
			}
		}
	}()
	select {
	case <-pipeDone:
		elapsed := time.Since(pipeStart)
		t.Logf("HalfCloseTrickle closed in %v (halfCloseIdle=%v, streamIdle=%v)", elapsed, halfCloseIdle, streamIdle)
		if elapsed > 1500*time.Millisecond {
			halfCloseIdle = origHalfClose
			t.Fatalf("half-closed pipe lingered %v (expected prompt close near %v)", elapsed, halfCloseIdle)
		}
	case <-time.After(2 * time.Second):
		_ = bServer.Close()
		<-pipeDone
		halfCloseIdle = origHalfClose
		t.Fatal("half-closed pipe deadline was overwritten back to streamIdle")
	}
	_ = aClient.Close()
	_ = bServer.Close()
	// Restore halfCloseIdle before launching multi-goroutine tunnel tests to avoid races.
	halfCloseIdle = origHalfClose

	// 3. Verify server.removeMuxSession / adopt zero vacated slice slots and cap sessions.
	srv := &server{cfg: &Config{Transport: "tcpmux", Conns: 2}, st: &Stats{}}
	capLim := srv.maxMuxSessions()
	if capLim != 64 {
		t.Fatalf("maxMuxSessions()=%d, want 64", capLim)
	}
	fakeSess := &stubMux{}
	srv.appendMuxSession(muxSession{sess: fakeSess, runID: [runIDLen]byte{1}})
	srv.removeMuxSession(fakeSess)
	if cap(srv.sessions) > 0 && srv.sessions[:1][0].sess != nil {
		t.Fatal("removeMuxSession retained dead session pointer in backing array")
	}
	srv.appendMuxSession(muxSession{sess: fakeSess, runID: [runIDLen]byte{1}})
	srv.adopt(context.Background(), [runIDLen]byte{2})
	if cap(srv.sessions) > 0 && srv.sessions[:1][0].sess != nil {
		t.Fatal("adopt retained stale session pointer in backing array")
	}

	// 4. Hammer Reverse TCP, Direct TCP, and Reverse tcpmux with half-close, RST, and blackhole peers.
	target := services(t)
	// Warm up one pair so shared pools/timers initialize before baseline.
	warmFwd, warmStop := startL4PairMode(t, "tcp", false, target, 4, 1)
	churnTCPAndUDP(t, warmFwd, 4, false)
	warmStop()
	time.Sleep(150 * time.Millisecond)
	settleRuntime()

	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	gBefore := runtime.NumGoroutine()
	fdBefore := openFDCount(t)

	modes := []struct {
		name      string
		transport string
		direct    bool
	}{
		{"reverse-tcp", "tcp", false},
		{"direct-tcp", "tcp", true},
		{"reverse-tcpmux", "tcpmux", false},
	}

	for _, m := range modes {
		fwd, stop := startL4PairMode(t, m.transport, m.direct, target, 4, 2)
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd))
		var wg sync.WaitGroup
		for i := range 90 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				conn, derr := net.DialTimeout("tcp", addr, 3*time.Second)
				if derr != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				payload := []byte("halfclose-rst-test")
				switch idx % 3 {
				case 0: // Half-close (CloseWrite)
					_, _ = conn.Write(payload)
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					_, _ = io.Copy(io.Discard, conn)
				case 1: // Abrupt RST (SetLinger(0))
					_, _ = conn.Write(payload)
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
				case 2: // Blackholed peer (silent then half-close)
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					time.Sleep(25 * time.Millisecond)
				}
				_ = conn.Close()
			}(i)
		}
		wg.Wait()
		stop()
	}

	time.Sleep(300 * time.Millisecond)
	settleRuntime()
	runtime.ReadMemStats(&msAfter)
	gAfter := runtime.NumGoroutine()
	fdAfter := openFDCount(t)
	heapDelta := int64(msAfter.HeapAlloc) - int64(msBefore.HeapAlloc)

	t.Logf("HalfCloseAndRST goroutines=%d->%d (delta=%+d) fds=%d->%d (delta=%+d) heapAlloc=%d->%d (delta=%+d bytes)",
		gBefore, gAfter, gAfter-gBefore, fdBefore, fdAfter, fdAfter-fdBefore, msBefore.HeapAlloc, msAfter.HeapAlloc, heapDelta)

	if gAfter-gBefore > 0 {
		t.Fatalf("goroutine leak after half-close/RST storm: delta=%+d (%d -> %d)", gAfter-gBefore, gBefore, gAfter)
	}
	if fdAfter-fdBefore > 0 {
		t.Fatalf("FD leak after half-close/RST storm: delta=%+d (%d -> %d)", fdAfter-fdBefore, fdBefore, fdAfter)
	}
	if heapDelta > 4<<20 {
		t.Fatalf("heap grew unexpectedly after half-close/RST storm: delta=%+d bytes", heapDelta)
	}
}

type stubMux struct{}

func (stubMux) OpenStream() (net.Conn, error)   { return nil, io.EOF }
func (stubMux) AcceptStream() (net.Conn, error) { return nil, io.EOF }
func (stubMux) CloseChan() <-chan struct{}      { ch := make(chan struct{}); close(ch); return ch }
func (stubMux) Close() error                    { return nil }

func TestL4TCPFlappingPeerNoReconnectStorm(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{"immediate-close", "close"},
		{"post-handshake-drop", "drop-after-auth"},
		{"post-handoff-zero-byte-drop", "drop-after-handoff"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var accepted atomic.Int64
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					accepted.Add(1)
					go func(conn net.Conn) {
						defer conn.Close()
						if tc.mode == "close" {
							return
						}
						guard := NewPeerGuard(testToken, false, "")
						sc, _, auth, herr := (&Config{Transport: "tcp", Token: testToken, Role: "iran"}).acceptCarrier(context.Background(), conn, guard)
						if herr != nil {
							return
						}
						if tc.mode == "drop-after-handoff" {
							_ = writeHeaderAuth(sc, auth, streamTarget{kind: kindTCP, port: 1})
						}
					}(c)
				}
			}()

			settleRuntime()
			gBefore := runtime.NumGoroutine()
			port := ln.Addr().(*net.TCPAddr).Port
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = Run(ctx, Config{
					Role:      "kharej",
					Transport: "tcp",
					Port:      port,
					RemoteIP:  "127.0.0.1",
					Token:     testToken,
					Profile:   catalog.ProfileEco,
					Pool:      4,
				}, &Stats{})
			}()

			// Let initial handshake wave trigger backoff, then measure a 500ms flapping window.
			time.Sleep(150 * time.Millisecond)
			a0 := accepted.Load()
			cpuStart := readCPURusageMS()
			time.Sleep(500 * time.Millisecond)
			cpuMS := readCPURusageMS() - cpuStart
			a1 := accepted.Load()

			cancel()
			<-done
			settleRuntime()
			gAfter := runtime.NumGoroutine()

			t.Logf("FlappingPeer[%s] cpu=%.2fms accepted=%d goroutines=%d->%d (delta=%+d)",
				tc.name, cpuMS, a1-a0, gBefore, gAfter, gAfter-gBefore)

			if cpuMS >= 50.0 {
				t.Fatalf("%s flapping peer CPU too high: %.2fms over 500ms", tc.name, cpuMS)
			}
			if a1-a0 > 12 {
				t.Fatalf("%s reconnect storm: %d accepts in 500ms", tc.name, a1-a0)
			}
			if gAfter-gBefore > 0 {
				t.Fatalf("%s goroutine leak: delta=%+d (%d -> %d)", tc.name, gAfter-gBefore, gBefore, gAfter)
			}
		})
	}
}

func TestL4TCPMemoryAndGCStabilityUnderChurn(t *testing.T) {
	target := services(t)
	payload := bytes.Repeat([]byte("CTUNNEL-GC-CHURN"), 4096) // 64 KiB

	// Warm up runtime and pools.
	warmFwd, warmStop := startL4PairMode(t, "tcpmux", false, target, 4, 2)
	churnTCPAndUDP(t, warmFwd, 8, false)
	warmStop()
	time.Sleep(150 * time.Millisecond)
	settleRuntime()

	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	gBefore := runtime.NumGoroutine()
	fdBefore := openFDCount(t)
	totStart, gcStart := readRuntimeCPUSeconds()

	for _, transport := range []string{"tcp", "tcpmux"} {
		fwd, stop := startL4PairMode(t, transport, false, target, 4, 2)
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for range 120 {
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					t.Errorf("%s dial: %v", transport, err)
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				errCh := make(chan error, 1)
				go func() {
					_, werr := conn.Write(payload)
					errCh <- werr
				}()
				reply := make([]byte, len(payload))
				if _, err := io.ReadFull(conn, reply); err != nil {
					t.Errorf("%s read: %v", transport, err)
					return
				}
				if werr := <-errCh; werr != nil {
					t.Errorf("%s write: %v", transport, werr)
				}
			}()
		}
		wg.Wait()
		stop()
	}

	totEnd, gcEnd := readRuntimeCPUSeconds()
	time.Sleep(250 * time.Millisecond)
	settleRuntime()
	runtime.ReadMemStats(&msAfter)
	gAfter := runtime.NumGoroutine()
	fdAfter := openFDCount(t)

	gcWindowFrac := 0.0
	if dt := totEnd - totStart; dt > 0 {
		gcWindowFrac = (gcEnd - gcStart) / dt
	}
	heapDelta := int64(msAfter.HeapAlloc) - int64(msBefore.HeapAlloc)

	t.Logf("ChurnGC gcCPUFrac=%.4f gcWindowFrac=%.4f numGC=%d->%d heapAlloc=%d->%d (delta=%+d bytes) goroutines=%d->%d (delta=%+d) fds=%d->%d (delta=%+d)",
		msAfter.GCCPUFraction, gcWindowFrac, msBefore.NumGC, msAfter.NumGC,
		msBefore.HeapAlloc, msAfter.HeapAlloc, heapDelta,
		gBefore, gAfter, gAfter-gBefore, fdBefore, fdAfter, fdAfter-fdBefore)

	if msAfter.GCCPUFraction >= 0.15 {
		t.Fatalf("overall GCCPUFraction too high: %.4f (want < 0.15)", msAfter.GCCPUFraction)
	}
	if gcWindowFrac >= 0.15 {
		t.Fatalf("churn window GC CPU fraction too high: %.4f (want < 0.15)", gcWindowFrac)
	}
	if heapDelta > 4<<20 {
		t.Fatalf("live HeapAlloc did not return near baseline: before=%d after=%d delta=%+d",
			msBefore.HeapAlloc, msAfter.HeapAlloc, heapDelta)
	}
	if gAfter-gBefore > 0 {
		t.Fatalf("goroutine leak after churn: delta=%+d (%d -> %d)", gAfter-gBefore, gBefore, gAfter)
	}
	if fdAfter-fdBefore > 0 {
		t.Fatalf("FD leak after churn: delta=%+d (%d -> %d)", fdAfter-fdBefore, fdBefore, fdAfter)
	}
}

// TestL4TCPStreamTLSReverseTurboNoGCCliff reproduces the exact production
// incident signature: KIND=tcp, REVERSE=1, PROFILE=turbo, STREAM_TLS=1 with
// concurrent connections bursting > 64 KiB (promoting copy buffers from 8 KiB
// to 64 KiB) and then staying idle. Promoted buffers must demote back to
// 8 KiB without corrupting TLS framing, GC CPU must stay low, and teardown must
// leave zero leaked goroutines or FDs.
func TestL4TCPStreamTLSReverseTurboNoGCCliff(t *testing.T) {
	target := services(t)
	identity, pin := testStreamIdentity(t)

	startTLS := func() (fwd int, stop func()) {
		t.Helper()
		tunPort, fwdPort := freePort(t), freePort(t)
		for fwdPort == tunPort {
			fwdPort = freePort(t)
		}
		iran := Config{
			Role:               "iran",
			Transport:          "tcp",
			Port:               tunPort,
			Token:              testToken,
			Forwards:           []Forward{{Listen: fwdPort, Target: target}},
			Profile:            catalog.ProfileTurbo,
			StreamTLS:          true,
			StreamIdentityPath: identity,
		}
		kharej := Config{
			Role:      "kharej",
			Transport: "tcp",
			Port:      tunPort,
			RemoteIP:  "127.0.0.1",
			Token:     testToken,
			Profile:   catalog.ProfileTurbo,
			StreamTLS: true,
			StreamPin: pin,
		}
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		var onceReady sync.Once
		iran.OnReady = func() { onceReady.Do(func() { close(ready) }) }
		st := &Stats{}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = Run(ctx, iran, st) }()
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("streamtls turbo iran not ready")
		}
		go func() { defer wg.Done(); _ = Run(ctx, kharej, nil) }()
		deadline := time.Now().Add(5 * time.Second)
		for st.Links.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if st.Links.Load() == 0 {
			cancel()
			wg.Wait()
			t.Fatal("streamtls turbo did not establish link")
		}
		var once sync.Once
		stop = func() {
			once.Do(func() {
				cancel()
				wg.Wait()
			})
		}
		t.Cleanup(stop)
		return fwdPort, stop
	}

	// Warm up pools once before taking baseline.
	warmFwd, warmStop := startTLS()
	churnTCPAndUDP(t, warmFwd, 4, false)
	warmStop()
	time.Sleep(150 * time.Millisecond)
	settleRuntime()

	var msBefore, msIdle, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	gBefore := runtime.NumGoroutine()
	fdBefore := openFDCount(t)

	fwd, stop := startTLS()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd))
	const conns = 64
	payload := bytes.Repeat([]byte("TLS-TURBO-DEMOTE"), 8192) // 128 KiB (> 64 KiB copyChunk)

	// Hold 64 concurrent STREAM_TLS connections open and push 128 KiB each so
	// every pump promotes from 8 KiB to 64 KiB.
	clients := make([]net.Conn, 0, conns)
	for i := range conns {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		clients = append(clients, c)
	}
	echoAll := func(tag string) {
		t.Helper()
		var wg sync.WaitGroup
		for i, c := range clients {
			wg.Add(1)
			go func(idx int, conn net.Conn) {
				defer wg.Done()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				errCh := make(chan error, 1)
				go func() {
					_, werr := conn.Write(payload)
					errCh <- werr
				}()
				reply := make([]byte, len(payload))
				if _, err := io.ReadFull(conn, reply); err != nil {
					t.Errorf("%s conn %d read: %v", tag, idx, err)
					return
				}
				if werr := <-errCh; werr != nil {
					t.Errorf("%s conn %d write: %v", tag, idx, werr)
					return
				}
				if !bytes.Equal(reply, payload) {
					t.Errorf("%s conn %d payload mismatch", tag, idx)
				}
			}(i, c)
		}
		wg.Wait()
	}

	totStart, gcStart := readRuntimeCPUSeconds()
	cpuStart := readCPURusageMS()
	echoAll("burst-1")

	// Leave all 64 TLS connections open and completely idle past demoteIdle (100ms).
	time.Sleep(350 * time.Millisecond)
	largeWhileIdle := activeLargeCopyBufs.Load()
	settleRuntime()
	runtime.ReadMemStats(&msIdle)
	idleHeapDelta := int64(msIdle.HeapAlloc) - int64(msBefore.HeapAlloc)

	// Measure idle CPU across the 64 open demoted TLS connections (must stay quiet).
	idleCPUStart := readCPURusageMS()
	time.Sleep(300 * time.Millisecond)
	idleCPUMS := readCPURusageMS() - idleCPUStart

	// Push a second 128 KiB burst on the exact same 64 connections to prove
	// short read-deadline demotion never corrupted streamtls framing.
	echoAll("burst-2")

	// Also verify a slow fragmented payload (> demoteIdle=100ms between halves)
	// transfers cleanly across STREAM_TLS without mid-record timeout corruption.
	fragConn := clients[0]
	_ = fragConn.SetDeadline(time.Now().Add(5 * time.Second))
	fragPayload := bytes.Repeat([]byte("SLOW-TLS-FRAG-"), 2400) // 33,600 bytes
	half := len(fragPayload) / 2
	fragErr := make(chan error, 1)
	go func() {
		if _, err := fragConn.Write(fragPayload[:half]); err != nil {
			fragErr <- err
			return
		}
		time.Sleep(220 * time.Millisecond)
		_, err := fragConn.Write(fragPayload[half:])
		fragErr <- err
	}()
	fragReply := make([]byte, len(fragPayload))
	if _, err := io.ReadFull(fragConn, fragReply); err != nil {
		t.Fatalf("slow fragmented STREAM_TLS read failed: %v", err)
	}
	if err := <-fragErr; err != nil {
		t.Fatalf("slow fragmented STREAM_TLS write failed: %v", err)
	}
	if !bytes.Equal(fragReply, fragPayload) {
		t.Fatal("slow fragmented STREAM_TLS payload mismatch")
	}

	// Verify canShortReadTimeout rejects streamtls connections and accepts raw sockets.
	rawA, rawB := tcpPair(t)
	if !canShortReadTimeout(rawA) {
		t.Fatal("canShortReadTimeout rejected *net.TCPConn")
	}
	srvTLS := &Config{Role: "iran", Transport: "tcp", StreamTLS: true, StreamIdentityPath: identity}
	cliTLS := &Config{Role: "kharej", Transport: "tcp", StreamTLS: true, StreamPin: pin}
	if err := srvTLS.prepareStreamTLS(); err != nil {
		t.Fatal(err)
	}
	if err := cliTLS.prepareStreamTLS(); err != nil {
		t.Fatal(err)
	}
	wrapErr := make(chan error, 1)
	var srvWrapped, cliWrapped net.Conn
	go func() {
		var werr error
		srvWrapped, werr = srvTLS.wrapStreamTLS(context.Background(), rawA, true)
		wrapErr <- werr
	}()
	var werr error
	cliWrapped, werr = cliTLS.wrapStreamTLS(context.Background(), rawB, false)
	if werr != nil {
		t.Fatal(werr)
	}
	if err := <-wrapErr; err != nil {
		_ = cliWrapped.Close()
		t.Fatal(err)
	}
	if canShortReadTimeout(srvWrapped) || canShortReadTimeout(cliWrapped) {
		_ = srvWrapped.Close()
		_ = cliWrapped.Close()
		t.Fatal("canShortReadTimeout must return false for streamtls/TLS connections")
	}
	_ = srvWrapped.Close()
	_ = cliWrapped.Close()

	for _, c := range clients {
		_ = c.Close()
	}
	stop()

	cpuMS := readCPURusageMS() - cpuStart
	totEnd, gcEnd := readRuntimeCPUSeconds()
	time.Sleep(250 * time.Millisecond)
	settleRuntime()
	runtime.ReadMemStats(&msAfter)
	gAfter := runtime.NumGoroutine()
	fdAfter := openFDCount(t)

	gcWindowFrac := 0.0
	if dt := totEnd - totStart; dt > 0 {
		gcWindowFrac = (gcEnd - gcStart) / dt
	}
	heapDelta := int64(msAfter.HeapAlloc) - int64(msBefore.HeapAlloc)

	// 64 active + 16 turbo pool = 80 STREAM_TLS pairs (160 TLS endpoints).
	// All promoted 64 KiB copy buffers must be demoted back to 8 KiB while idle,
	// leaving activeLargeCopyBufs == 0 and idleHeapDelta bounded (only TLS state + 8 KiB pumps).
	t.Logf("StreamTLSTurbo cpu=%.2fms idleCPU=%.2fms gcCPUFrac=%.4f gcWindowFrac=%.4f largeBufsIdle=%d idleHeapDelta=%+d idleObjs=%d->%d afterHeapDelta=%+d goroutines=%d->%d (delta=%+d) fds=%d->%d (delta=%+d)",
		cpuMS, idleCPUMS, msAfter.GCCPUFraction, gcWindowFrac,
		largeWhileIdle, idleHeapDelta, msBefore.HeapObjects, msIdle.HeapObjects, heapDelta, gBefore, gAfter, gAfter-gBefore, fdBefore, fdAfter, fdAfter-fdBefore)

	if largeWhileIdle != 0 {
		t.Fatalf("expected all promoted 64 KiB buffers to demote while idle, still active=%d", largeWhileIdle)
	}
	if idleHeapDelta > 16<<20 {
		t.Fatalf("idle STREAM_TLS heap stayed bloated (buffers not demoted?): delta=%+d bytes", idleHeapDelta)
	}
	if idleCPUMS >= 50.0 {
		t.Fatalf("idle STREAM_TLS CPU too high after demotion: %.2fms over 300ms", idleCPUMS)
	}
	if msAfter.GCCPUFraction >= 0.15 {
		t.Fatalf("overall GCCPUFraction too high: %.4f (want < 0.15)", msAfter.GCCPUFraction)
	}
	if gcWindowFrac >= 0.15 {
		t.Fatalf("STREAM_TLS turbo window GC CPU fraction too high: %.4f (want < 0.15)", gcWindowFrac)
	}
	if heapDelta > 4<<20 {
		t.Fatalf("live HeapAlloc did not return near baseline after teardown: delta=%+d bytes", heapDelta)
	}
	if gAfter-gBefore > 0 {
		t.Fatalf("goroutine leak after STREAM_TLS turbo test: delta=%+d (%d -> %d)", gAfter-gBefore, gBefore, gAfter)
	}
	if fdAfter-fdBefore > 0 {
		t.Fatalf("FD leak after STREAM_TLS turbo test: delta=%+d (%d -> %d)", fdAfter-fdBefore, fdBefore, fdAfter)
	}
}
