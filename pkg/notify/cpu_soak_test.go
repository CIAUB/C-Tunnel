package notify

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
)

func nfReadCPU() (time.Duration, int) {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu := time.Duration(ru.Utime.Sec+ru.Stime.Sec)*time.Second +
		time.Duration(ru.Utime.Usec+ru.Stime.Usec)*time.Microsecond
	return cpu, runtime.NumGoroutine()
}

func TestNotifyEmptyUpdatesStormCPU(t *testing.T) {
	prevBase := APIBase
	t.Cleanup(func() { APIBase = prevBase })

	var reqs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			// Misbehaving proxy/server returning immediate empty 200 OK instead of long-polling.
			fmt.Fprint(w, `{"ok":true,"result":[]}`)
			return
		}
		fmt.Fprint(w, `{"ok":true,"result":true}`)
	}))
	t.Cleanup(srv.Close)
	APIBase = srv.URL

	r := newRig(t, func(c *Config) { c.PremiumEmoji = "off" }, catalog.TunnelConfig{Name: "t1", Role: "iran", Method: "tcp"})
	n := r.n
	n.reload()

	var pf *os.File
	if pdir := os.Getenv("CPU_SOAK_PROFILE_DIR"); pdir != "" {
		_ = os.MkdirAll(pdir, 0o755)
		if f, err := os.Create(filepath.Join(pdir, "notify_empty_poll.pprof")); err == nil {
			if pprof.StartCPUProfile(f) == nil {
				pf = f
			} else {
				_ = f.Close()
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.poller(ctx)
	}()

	time.Sleep(150 * time.Millisecond)
	r0 := reqs.Load()
	c0, g0 := nfReadCPU()
	t0 := time.Now()
	time.Sleep(1500 * time.Millisecond)
	wall := time.Since(t0)
	c1, g1 := nfReadCPU()
	r1 := reqs.Load()
	cancel()
	<-done
	if pf != nil {
		pprof.StopCPUProfile()
		_ = pf.Close()
	}

	dc := c1 - c0
	pct := float64(dc) / float64(wall) * 100
	t.Logf("CPU notify-empty-poll      wall=%dms rusage=%dms cpuPct=%.2f%% reqs=%d g=%d->%d",
		wall.Milliseconds(), dc.Milliseconds(), pct, r1-r0, g0, g1)
	if os.Getenv("CPU_SOAK_BASELINE") == "" && (r1-r0 > 10 || pct > 10.0) {
		t.Errorf("immediate empty getUpdates caused poll storm: reqs=%d cpuPct=%.2f%%", r1-r0, pct)
	}
}

func TestNotifyErrorStormCPU(t *testing.T) {
	prevBase := APIBase
	t.Cleanup(func() { APIBase = prevBase })

	var reqs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"ok":false,"error_code":503,"description":"busy"}`)
	}))
	t.Cleanup(srv.Close)
	APIBase = srv.URL

	r := newRig(t, func(c *Config) { c.PremiumEmoji = "off" }, catalog.TunnelConfig{Name: "t1", Role: "iran", Method: "tcp"})
	n := r.n
	n.reload()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.poller(ctx)
	}()

	time.Sleep(150 * time.Millisecond)
	r0 := reqs.Load()
	c0, g0 := nfReadCPU()
	t0 := time.Now()
	time.Sleep(2000 * time.Millisecond)
	wall := time.Since(t0)
	c1, g1 := nfReadCPU()
	r1 := reqs.Load()
	cancel()
	<-done

	dc := c1 - c0
	pct := float64(dc) / float64(wall) * 100
	t.Logf("CPU notify-error-storm     wall=%dms rusage=%dms cpuPct=%.2f%% reqs=%d g=%d->%d",
		wall.Milliseconds(), dc.Milliseconds(), pct, r1-r0, g0, g1)
	if os.Getenv("CPU_SOAK_BASELINE") == "" && (r1-r0 > 5 || pct > 10.0) {
		t.Errorf("503 poll storm too noisy: reqs=%d cpuPct=%.2f%%", r1-r0, pct)
	}
}

func TestNotifyPollerResumesAfterEmptyBurst(t *testing.T) {
	prevBase := APIBase
	t.Cleanup(func() { APIBase = prevBase })

	var polls atomic.Int64
	gotMsg := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			switch polls.Add(1) {
			case 1:
				fmt.Fprint(w, `{"ok":true,"result":[]}`)
			case 2:
				fmt.Fprint(w, `{"ok":true,"result":[{"update_id":10,"message":{"chat":{"id":424242},"from":{"id":424242},"text":"/start"}}]}`)
			default:
				<-r.Context().Done()
			}
		case strings.HasSuffix(r.URL.Path, "/setMyCommands"):
			fmt.Fprint(w, `{"ok":true,"result":true}`)
		default:
			select {
			case gotMsg <- struct{}{}:
			default:
			}
			fmt.Fprint(w, `{"ok":true,"result":{"message_id":1}}`)
		}
	}))
	t.Cleanup(srv.Close)
	APIBase = srv.URL

	r := newRig(t, func(c *Config) { c.PremiumEmoji = "off" }, catalog.TunnelConfig{Name: "t1", Role: "iran", Method: "tcp"})
	n := r.n
	n.reload()
	stop := runPoller(t, n)
	defer stop()

	select {
	case <-gotMsg:
	case <-time.After(4 * time.Second):
		t.Fatalf("poller did not recover after empty response (polls=%d)", polls.Load())
	}
}
