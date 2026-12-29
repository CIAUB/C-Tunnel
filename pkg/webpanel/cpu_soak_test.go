package webpanel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

func wpReadCPU() (time.Duration, int) {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu := time.Duration(ru.Utime.Sec+ru.Stime.Sec)*time.Second +
		time.Duration(ru.Utime.Usec+ru.Stime.Usec)*time.Microsecond
	return cpu, runtime.NumGoroutine()
}

func TestWebPanelBackgroundCPU(t *testing.T) {
	dir := t.TempDir()
	st := &catalog.Store{Dir: dir, PanelCode: "testcode"}
	for i := range 6 {
		st.Tunnels = append(st.Tunnels, catalog.TunnelConfig{
			Name:     fmt.Sprintf("tun-%d", i),
			Role:     "iran",
			Method:   "gre",
			LocalIP:  "1.1.1.1",
			RemoteIP: "2.2.2.2",
		})
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	prevRun := tunnel.Run
	t.Cleanup(func() { tunnel.Run = prevRun })

	var systemctlCalls atomic.Int64
	var pingCalls atomic.Int64
	tunnel.Run = func(name string, args ...string) (string, error) {
		switch name {
		case "systemctl":
			systemctlCalls.Add(1)
			if len(args) > 0 && args[0] == "is-active" {
				var lines []string
				for range args[1:] {
					lines = append(lines, "active")
				}
				return strings.Join(lines, "\n"), nil
			}
			return "active", nil
		case "ping":
			pingCalls.Add(1)
			return "3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 10.0/12.0/14.0/1.0 ms", nil
		default:
			return "", nil
		}
	}

	s := NewServer(dir, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.background(ctx)
	}()

	var pf *os.File
	if pdir := os.Getenv("CPU_SOAK_PROFILE_DIR"); pdir != "" {
		_ = os.MkdirAll(pdir, 0o755)
		if f, err := os.Create(filepath.Join(pdir, "webpanel_bg.pprof")); err == nil {
			if pprof.StartCPUProfile(f) == nil {
				pf = f
			} else {
				_ = f.Close()
			}
		}
	}

	// Wait just over 2 telemetry ticks (~8.5s) to measure steady-state subprocess & CPU cost.
	c0, g0 := wpReadCPU()
	sc0, pc0 := systemctlCalls.Load(), pingCalls.Load()
	t0 := time.Now()
	time.Sleep(8500 * time.Millisecond)
	wall := time.Since(t0)
	c1, g1 := wpReadCPU()
	sc1, pc1 := systemctlCalls.Load(), pingCalls.Load()
	cancel()
	<-done
	if pf != nil {
		pprof.StopCPUProfile()
		_ = pf.Close()
	}

	dc := c1 - c0
	pct := float64(dc) / float64(wall) * 100
	t.Logf("CPU webpanel-bg-6tun       wall=%dms rusage=%dms cpuPct=%.2f%% systemctl=%d ping=%d g=%d->%d",
		wall.Milliseconds(), dc.Milliseconds(), pct, sc1-sc0, pc1-pc0, g0, g1)

	if os.Getenv("CPU_SOAK_BASELINE") == "" {
		// Batched status lookup should avoid redundant per-tunnel systemctl calls inside MeasurePing.
		if sc1-sc0 > 4 {
			t.Errorf("excessive systemctl forks in 8.5s background window: got %d (want <= 4)", sc1-sc0)
		}
		if pct > 10.0 {
			t.Errorf("webpanel background CPU too high: %.2f%%", pct)
		}
	}
}

func TestWebPanelSecurityHeadersChurnCPU(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	h := c.server.Handler()
	base := c.server.config().BasePath

	c0, g0 := wpReadCPU()
	t0 := time.Now()
	for range 500 {
		req := httptest.NewRequest(http.MethodGet, base+"/api/session", nil)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
	}
	wall := time.Since(t0)
	c1, g1 := wpReadCPU()
	dc := c1 - c0
	t.Logf("CPU webpanel-500-session   wall=%dms rusage=%dms g=%d->%d",
		wall.Milliseconds(), dc.Milliseconds(), g0, g1)
	if os.Getenv("CPU_SOAK_BASELINE") == "" && dc > 1500*time.Millisecond {
		t.Errorf("500 /api/session requests used too much CPU: %dms", dc.Milliseconds())
	}
}
