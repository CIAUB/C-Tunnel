package faketcp

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"syscall"
	"testing"
	"time"
)

func ftReadCPU() (time.Duration, int) {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu := time.Duration(ru.Utime.Sec+ru.Stime.Sec)*time.Second +
		time.Duration(ru.Utime.Usec+ru.Stime.Usec)*time.Microsecond
	return cpu, runtime.NumGoroutine()
}

func TestFakeTCPIdleCPU(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	opts := &Options{KeepAliveInterval: 10 * time.Second, IdleTimeout: 35 * time.Second}
	sc := StreamConfig{MTU: DefaultMTU, Window: 2048, Interval: 10}
	ln, err := ListenStream("127.0.0.1:0", token, opts, sc)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvDone := make(chan struct{})
	var srvConn interface{ Close() error }
	go func() {
		defer close(srvDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		srvConn = c
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialStream(ctx, ln.Addr().String(), token, opts, sc)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	<-srvDone
	if srvConn != nil {
		defer srvConn.Close()
	}

	// Send one byte so both ends are established and running, then sit idle.
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)

	var pf *os.File
	if dir := os.Getenv("CPU_SOAK_PROFILE_DIR"); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
		if f, err := os.Create(filepath.Join(dir, "faketcp_idle.pprof")); err == nil {
			if pprof.StartCPUProfile(f) == nil {
				pf = f
			} else {
				_ = f.Close()
			}
		}
	}

	for w := 1; w <= 2; w++ {
		c0, g0 := ftReadCPU()
		t0 := time.Now()
		time.Sleep(1500 * time.Millisecond)
		wall := time.Since(t0)
		c1, g1 := ftReadCPU()
		dc := c1 - c0
		pct := float64(dc) / float64(wall) * 100
		t.Logf("CPU faketcp-idle-win-%d     wall=%dms rusage=%dms cpuPct=%.2f%% g=%d->%d",
			w, wall.Milliseconds(), dc.Milliseconds(), pct, g0, g1)
		if os.Getenv("CPU_SOAK_BASELINE") == "" && (pct > 15.0 || g1-g0 > 2) {
			t.Errorf("faketcp idle window %d too high: cpuPct=%.2f%% g=%d->%d", w, pct, g0, g1)
		}
	}
	if pf != nil {
		pprof.StopCPUProfile()
		_ = pf.Close()
	}
}

func TestFakeTCPStreamConnThrottlesAndRestores(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	opts := &Options{KeepAliveInterval: 10 * time.Second, IdleTimeout: 35 * time.Second}
	sc := StreamConfig{MTU: DefaultMTU, Window: 2048, Interval: 10}
	ln, err := ListenStream("127.0.0.1:0", token, opts, sc)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvDone := make(chan struct{})
	var srvConn interface{ Close() error }
	go func() {
		defer close(srvDone)
		if c, err := ln.Accept(); err == nil {
			srvConn = c
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := DialStream(ctx, ln.Addr().String(), token, opts, sc)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	<-srvDone
	if srvConn != nil {
		defer srvConn.Close()
	}

	fc := cli.(*streamConn)
	if fc.slow.Load() {
		t.Fatal("fresh streamConn started in slow mode")
	}
	fc.lastData.Store(time.Now().Add(-kcpIdleSwitchAfter - time.Millisecond).UnixNano())
	fc.maybeIdle()
	if !fc.slow.Load() {
		t.Fatal("streamConn did not enter slow mode after idle threshold")
	}
	if _, err := fc.Write([]byte("12345678")); err != nil {
		t.Fatal(err)
	}
	if !fc.slow.Load() {
		t.Fatal("streamConn woke from slow mode on 8-byte keepalive header")
	}
	if _, err := fc.Write([]byte("wake-data-frame")); err != nil {
		t.Fatal(err)
	}
	if fc.slow.Load() {
		t.Fatal("streamConn stayed in slow mode after Write")
	}
}
