package l4

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

type cpuSnap struct {
	wall        time.Time
	rusageUser  time.Duration
	rusageSys   time.Duration
	metricTotal time.Duration
	metricGC    time.Duration
	goroutines  int
}

func readCPUMetrics() (total, gc time.Duration) {
	samples := []metrics.Sample{
		{Name: "/cpu/classes/total:cpu-seconds"},
		{Name: "/cpu/classes/gc/total:cpu-seconds"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64 {
		total = time.Duration(samples[0].Value.Float64() * float64(time.Second))
	}
	if samples[1].Value.Kind() == metrics.KindFloat64 {
		gc = time.Duration(samples[1].Value.Float64() * float64(time.Second))
	}
	return total, gc
}

func readRusageCPU() (user, sys time.Duration) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0
	}
	user = time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond
	sys = time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
	return user, sys
}

func takeCPUSnap() cpuSnap {
	u, s := readRusageCPU()
	tot, gc := readCPUMetrics()
	return cpuSnap{
		wall:        time.Now(),
		rusageUser:  u,
		rusageSys:   s,
		metricTotal: tot,
		metricGC:    gc,
		goroutines:  runtime.NumGoroutine(),
	}
}

type cpuResult struct {
	label      string
	wall       time.Duration
	rusageCPU  time.Duration
	rusageUser time.Duration
	rusageSys  time.Duration
	metricCPU  time.Duration
	metricGC   time.Duration
	cpuPct     float64
	gStart     int
	gEnd       int
}

func measureCPUWindow(t *testing.T, label string, d time.Duration) cpuResult {
	t.Helper()
	var profFile *os.File
	if dir := os.Getenv("CPU_SOAK_PROFILE_DIR"); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err == nil {
			safe := label
			for i := 0; i < len(safe); i++ {
				if safe[i] == '/' || safe[i] == ' ' {
					b := []byte(safe)
					b[i] = '_'
					safe = string(b)
				}
			}
			if f, err := os.Create(filepath.Join(dir, "l4_"+safe+".pprof")); err == nil {
				if pprof.StartCPUProfile(f) == nil {
					profFile = f
				} else {
					_ = f.Close()
				}
			}
		}
	}
	before := takeCPUSnap()
	time.Sleep(d)
	after := takeCPUSnap()
	if profFile != nil {
		pprof.StopCPUProfile()
		_ = profFile.Close()
	}
	wall := after.wall.Sub(before.wall)
	ru := after.rusageUser - before.rusageUser
	rs := after.rusageSys - before.rusageSys
	rcpu := ru + rs
	mcpu := after.metricTotal - before.metricTotal
	mgc := after.metricGC - before.metricGC
	pct := 0.0
	if wall > 0 {
		pct = float64(rcpu) / float64(wall) * 100
	}
	res := cpuResult{
		label:      label,
		wall:       wall,
		rusageCPU:  rcpu,
		rusageUser: ru,
		rusageSys:  rs,
		metricCPU:  mcpu,
		metricGC:   mgc,
		cpuPct:     pct,
		gStart:     before.goroutines,
		gEnd:       after.goroutines,
	}
	t.Logf("CPU %-24s wall=%dms rusage=%dms (u=%dms s=%dms) cpuPct=%.2f%% metrics=%dms gc=%dms g=%d->%d",
		res.label,
		wall.Milliseconds(),
		rcpu.Milliseconds(),
		ru.Milliseconds(),
		rs.Milliseconds(),
		pct,
		mcpu.Milliseconds(),
		mgc.Milliseconds(),
		res.gStart,
		res.gEnd,
	)
	return res
}

func isCPUBaseline() bool {
	return os.Getenv("CPU_SOAK_BASELINE") != ""
}

func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestL4IdleCPU(t *testing.T) {
	target := services(t)
	identity, pin := testStreamIdentity(t)

	cases := []struct {
		name      string
		transport string
		streamTLS bool
		pool      int
		warmup    time.Duration
		window    time.Duration
	}{
		{"idle-atlas", catalog.MethodAtlas, true, 1, 500 * time.Millisecond, 1500 * time.Millisecond},
		{"idle-helios", catalog.MethodHelios, true, 1, 300 * time.Millisecond, 1000 * time.Millisecond},
		{"idle-faketcp", catalog.MethodFakeTCP, false, 1, 300 * time.Millisecond, 1500 * time.Millisecond},
		{"idle-udpmux", "udpmux", false, 1, 300 * time.Millisecond, 1500 * time.Millisecond},
		{"idle-game-kcp", "game-kcp", false, 1, 300 * time.Millisecond, 1500 * time.Millisecond},
		{"idle-game-udp", "game-udp", false, 1, 300 * time.Millisecond, 1500 * time.Millisecond},
		{"idle-game-fec", "game-fec", false, 1, 300 * time.Millisecond, 1500 * time.Millisecond},
		{"idle-udp-pool4", "udp", false, 4, 5200 * time.Millisecond, 1500 * time.Millisecond},
		{"idle-wsmux", "wsmux", false, 1, 300 * time.Millisecond, 1000 * time.Millisecond},
		{"idle-quicgram", catalog.MethodQUICDatagram, true, 1, 300 * time.Millisecond, 1500 * time.Millisecond},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tunPort, fwdPort := freePort(t), freePort(t)
			for fwdPort == tunPort {
				fwdPort = freePort(t)
			}
			pool := tc.pool
			iran := Config{
				Role:      "iran",
				Transport: tc.transport,
				Port:      tunPort,
				Token:     testToken,
				Forwards:  []Forward{{Listen: fwdPort, Target: target}},
				Profile:   catalog.ProfileEco,
				Pool:      pool,
				Conns:     1,
				StreamTLS: tc.streamTLS,
			}
			kharej := Config{
				Role:      "kharej",
				Transport: tc.transport,
				Port:      tunPort,
				RemoteIP:  "127.0.0.1",
				Token:     testToken,
				Profile:   catalog.ProfileEco,
				Pool:      pool,
				Conns:     1,
				StreamTLS: tc.streamTLS,
			}
			if tc.streamTLS {
				iran.StreamIdentityPath = identity
				kharej.StreamPin = pin
			}
			ctx, cancel := context.WithCancel(context.Background())
			ready := make(chan struct{})
			var once sync.Once
			iran.OnReady = func() { once.Do(func() { close(ready) }) }
			st := &Stats{}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _ = Run(ctx, iran, st) }()
			select {
			case <-ready:
			case <-time.After(10 * time.Second):
				cancel()
				t.Fatalf("%s iran not ready", tc.name)
			}
			go func() { defer wg.Done(); _ = Run(ctx, kharej, nil) }()
			deadline := time.Now().Add(10 * time.Second)
			for st.Links.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if st.Links.Load() == 0 {
				cancel()
				wg.Wait()
				t.Fatalf("%s no link", tc.name)
			}
			// Send one TCP echo so the session is fully active, then let it sit idle.
			churnTCPAndUDP(t, fwdPort, 1, false)
			// Skip full 5s wait in short non-baseline runs for udp-pool4 unless explicitly testing baseline.
			warmup := tc.warmup
			if !isCPUBaseline() && tc.name == "idle-udp-pool4" {
				warmup = 5200 * time.Millisecond
			}
			time.Sleep(warmup)
			res := measureCPUWindow(t, tc.name, tc.window)
			cancel()
			wg.Wait()

			if !isCPUBaseline() {
				// Idle single tunnel pair should stay well under 15% of one core.
				if res.cpuPct > 15.0 {
					t.Errorf("%s idle CPU too high: %.2f%% (%dms over %dms)", tc.name, res.cpuPct, res.rusageCPU.Milliseconds(), res.wall.Milliseconds())
				}
				if res.gEnd-res.gStart > 2 {
					t.Errorf("%s goroutine drift during idle: %d -> %d", tc.name, res.gStart, res.gEnd)
				}
			}
		})
	}
}

func TestL4DisconnectedPeerStormCPU(t *testing.T) {
	t.Run("tcp-pool-refused", func(t *testing.T) {
		port := closedLoopbackPort(t)
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = Run(ctx, Config{
				Role:      "kharej",
				Transport: "tcp",
				Port:      port,
				RemoteIP:  "127.0.0.1",
				Token:     testToken,
				Profile:   catalog.ProfileEco,
				Pool:      8,
			}, &Stats{})
		}()
		time.Sleep(200 * time.Millisecond)
		res := measureCPUWindow(t, "storm-tcp-refused", 2500*time.Millisecond)
		cancel()
		wg.Wait()
		if !isCPUBaseline() && res.cpuPct > 10.0 {
			t.Errorf("tcp pool refused storm CPU too high: %.2f%%", res.cpuPct)
		}
	})

	t.Run("tcp-pool-accept-drop", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var accepted atomic.Int64
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				// Complete a valid server handshake, then immediately close the socket
				// before any target header arrives (simulates restarting/failing peer).
				go func(conn net.Conn) {
					defer conn.Close()
					guard := NewPeerGuard(testToken, false, "")
					_, _, _, _ = (&Config{Transport: "tcp", Token: testToken, Role: "iran"}).acceptCarrier(context.Background(), conn, guard)
				}(c)
			}
		}()
		port := ln.Addr().(*net.TCPAddr).Port
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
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
		time.Sleep(150 * time.Millisecond)
		a0 := accepted.Load()
		res := measureCPUWindow(t, "storm-tcp-accept-drop", 2000*time.Millisecond)
		a1 := accepted.Load()
		cancel()
		wg.Wait()
		t.Logf("storm-tcp-accept-drop accepted=%d", a1-a0)
		if !isCPUBaseline() && (a1-a0 > 20 || res.cpuPct > 15.0) {
			t.Errorf("accept-drop reconnect storm: accepted=%d cpuPct=%.2f%%", a1-a0, res.cpuPct)
		}
	})

	t.Run("udpmux-dial-drop", func(t *testing.T) {
		// Listen on a raw UDP socket that discards everything, simulating unreachable UDP peer.
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		port := pc.LocalAddr().(*net.UDPAddr).Port
		// Close immediately or respond with garbage on accept: here we open a real listener
		// that finishes handshake with wrong/closed stream so client keeps redialing.
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = Run(ctx, Config{
				Role:      "kharej",
				Transport: "udpmux",
				Port:      port,
				RemoteIP:  "127.0.0.1",
				Token:     testToken,
				Profile:   catalog.ProfileEco,
				Conns:     4,
			}, &Stats{})
		}()
		time.Sleep(150 * time.Millisecond)
		res := measureCPUWindow(t, "storm-udpmux-drop", 2500*time.Millisecond)
		cancel()
		wg.Wait()
		if !isCPUBaseline() && res.cpuPct > 15.0 {
			t.Errorf("udpmux unreachable storm CPU too high: %.2f%%", res.cpuPct)
		}
	})

	t.Run("direct-tcp-refused", func(t *testing.T) {
		port := closedLoopbackPort(t)
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = Run(ctx, Config{
				Role:      "iran",
				Transport: "tcp",
				Direct:    true,
				Port:      port,
				RemoteIP:  "127.0.0.1",
				Token:     testToken,
				Profile:   catalog.ProfileEco,
				Pool:      8,
			}, &Stats{})
		}()
		time.Sleep(200 * time.Millisecond)
		res := measureCPUWindow(t, "storm-direct-refused", 2500*time.Millisecond)
		cancel()
		wg.Wait()
		if !isCPUBaseline() && res.cpuPct > 10.0 {
			t.Errorf("direct tcp refused storm CPU too high: %.2f%%", res.cpuPct)
		}
	})
}

func TestL4ChurnCPUStability(t *testing.T) {
	target := services(t)
	identity, pin := testStreamIdentity(t)

	transports := []struct {
		name      string
		transport string
		streamTLS bool
		udp       bool
	}{
		{"atlas", catalog.MethodAtlas, true, true},
		{"faketcp", catalog.MethodFakeTCP, false, true},
		{"udpmux", "udpmux", false, true},
		{"wsmux", "wsmux", false, true},
	}

	var results []cpuResult
	for w := 1; w <= 3; w++ {
		before := takeCPUSnap()
		for _, tc := range transports {
			fwd, stop := startL4Pair(t, tc.transport, target, tc.streamTLS, identity, pin)
			churnTCPAndUDP(t, fwd, 12, tc.udp)
			stop()
		}
		time.Sleep(100 * time.Millisecond)
		after := takeCPUSnap()
		wall := after.wall.Sub(before.wall)
		rcpu := (after.rusageUser - before.rusageUser) + (after.rusageSys - before.rusageSys)
		res := cpuResult{
			label:     fmt.Sprintf("churn-win-%d", w),
			wall:      wall,
			rusageCPU: rcpu,
			cpuPct:    float64(rcpu) / float64(wall) * 100,
			gStart:    before.goroutines,
			gEnd:      after.goroutines,
		}
		results = append(results, res)
		t.Logf("CPU %-24s wall=%dms rusage=%dms cpuPct=%.2f%% g=%d->%d",
			res.label, wall.Milliseconds(), rcpu.Milliseconds(), res.cpuPct, res.gStart, res.gEnd)
	}
	if !isCPUBaseline() {
		// Window 3 must not drift far above window 1 or leak goroutines.
		if results[2].gEnd-results[0].gStart > 4 {
			t.Errorf("goroutine drift across churn windows: %d -> %d", results[0].gStart, results[2].gEnd)
		}
		if results[0].rusageCPU > 0 && results[2].rusageCPU > results[0].rusageCPU*2+50*time.Millisecond {
			t.Errorf("CPU drift across churn windows: w1=%dms w3=%dms", results[0].rusageCPU.Milliseconds(), results[2].rusageCPU.Milliseconds())
		}
	}
}

func TestIdleKCPConnThrottlesAndRestores(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	cfg := Config{Role: "kharej", Transport: "game-kcp", Token: testToken, RemoteIP: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	conn, err := dialKCP(&cfg, pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	mk := conn.(*managedKCPConn)
	ic := mk.Conn.(*idleKCPConn)
	if ic.slow.Load() {
		t.Fatal("fresh KCP session started in slow mode")
	}
	// Backdate lastData past kcpIdleSwitchAfter and invoke the idle callback directly.
	ic.lastData.Store(time.Now().Add(-kcpIdleSwitchAfter - time.Millisecond).UnixNano())
	ic.maybeIdle()
	if !ic.slow.Load() {
		t.Fatal("idleKCPConn did not enter slow mode after idle threshold")
	}
	if ic.pathActive() {
		t.Fatal("idleKCPConn reported pathActive while idle")
	}
	// An 8-byte smux NOP keepalive header must not wake slow mode.
	_, _ = ic.Write([]byte("12345678"))
	if !ic.slow.Load() {
		t.Fatal("idleKCPConn woke from slow mode on 8-byte keepalive header")
	}
	// Writing payload > 8 bytes immediately restores fast interval and marks path active.
	_, _ = ic.Write([]byte("wake-data-frame"))
	if ic.slow.Load() {
		t.Fatal("idleKCPConn stayed in slow mode after Write")
	}
	if !ic.pathActive() {
		t.Fatal("idleKCPConn did not report pathActive after Write")
	}
}
