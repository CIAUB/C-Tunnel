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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

func notifyReadVmRSSKiB() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				v, _ := strconv.ParseUint(f[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func notifySample(t *testing.T, label string) (g int, ha, hi, ho, rss uint64) {
	t.Helper()
	for range 3 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	g = runtime.NumGoroutine()
	ha, hi, ho, rss = ms.HeapAlloc, ms.HeapInuse, ms.HeapObjects, notifyReadVmRSSKiB()
	t.Logf("SOAK %-16s: goroutines=%d heapAlloc=%d heapInuse=%d heapObjs=%d vmRSSKiB=%d", label, g, ha, hi, ho, rss)
	return
}

func notifyWriteProfiles(t *testing.T, prefix string) {
	t.Helper()
	dir := os.Getenv("SOAK_PROFILE_DIR")
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o755)
	if f, err := os.Create(filepath.Join(dir, prefix+"_heap.pb.gz")); err == nil {
		_ = pprof.WriteHeapProfile(f)
		_ = f.Close()
	}
	if f, err := os.Create(filepath.Join(dir, prefix+"_goroutine.txt")); err == nil {
		_ = pprof.Lookup("goroutine").WriteTo(f, 2)
		_ = f.Close()
	}
}

func TestNotifyLeakSoak(t *testing.T) {
	prevBase, prevCfg, prevState, prevStatus := APIBase, ConfigPath, StatePath, StatusPath
	t.Cleanup(func() {
		APIBase, ConfigPath, StatePath, StatusPath = prevBase, prevCfg, prevState, prevStatus
	})

	var reqCount atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			// Return trailing whitespace/bytes to exercise HTTP keep-alive draining,
			// alternating with 503 and 409 responses.
			switch n % 5 {
			case 0:
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, `{"ok":false,"error_code":409,"description":"conflict"}   `)
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, `{"ok":false,"error_code":503,"description":"busy"}   `)
			default:
				fmt.Fprintf(w, `{"ok":true,"result":[{"update_id":%d,"message":{"chat":{"id":424242},"from":{"id":424242},"text":"/start"}}]}   `, n)
			}
		default:
			fmt.Fprint(w, `{"ok":true,"result":{"message_id":1}}   `)
		}
	}))
	t.Cleanup(srv.Close)
	APIBase = srv.URL

	r := newRig(t, func(c *Config) { c.PremiumEmoji = "off" }, catalog.TunnelConfig{Name: "t1", Role: "iran", Method: "tcp"})
	n := r.n
	now := time.Now()
	n.Now = func() time.Time { return now }
	n.reload()

	cycles := 60
	if s := os.Getenv("SOAK_CYCLES"); s != "" {
		if v, err := strconv.Atoi(s); err == nil && v > 0 {
			cycles = v
		}
	}

	// Warmup one call.
	ctx, cancel := context.WithCancel(context.Background())
	_, _ = n.bot.Updates(ctx, 0, time.Second)
	cancel()

	g0, ha0, hi0, ho0, rss0 := notifySample(t, "start")

	// 1. Bot polling + token reload churn with Via() transports.
	for i := range cycles {
		pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = n.bot.Updates(pctx, int64(i), time.Second)
		pcancel()

		// Token rotation exercises reload()'s old-bot cleanup.
		if i%3 == 0 {
			cfg := LoadConfigOrDefault(n)
			cfg.Token = fmt.Sprintf("123456:soak-token-%d", i)
			if err := SaveConfig(cfg); err == nil {
				// Force modtime change / reload.
				n.mu.Lock()
				n.cfgTime = time.Time{}
				n.mu.Unlock()
				n.reload()
			}
		}

		// 2. Callback prompt expiration churn across many actors.
		actor := int64(10000 + i)
		n.Handle(context.Background(), n.bot, Update{
			UpdateID: int64(i + 1),
			Callback: &Callback{
				ID:      fmt.Sprintf("cb-%d", i),
				From:    &User{ID: 424242},
				Message: &Message{MessageID: 1, Chat: Chat{ID: 424242}},
				Data:    "bk-rs:keep",
			},
		})
		// Directly insert expired entries simulating many distinct actors abandoning prompts.
		n.mu.Lock()
		n.restoreWait[actor] = restorePrompt{expires: now.Add(-time.Minute)}
		n.quotaWait[actor] = quotaPrompt{tunnel: "t1", expires: now.Add(-time.Minute)}
		n.adminWait[actor] = adminPrompt{expires: now.Add(-time.Minute)}
		n.packWait[actor] = packPrompt{expires: now.Add(-time.Minute)}
		n.mu.Unlock()

		// 3. SendTest churn (creates Via() bot transport).
		if i%5 == 0 {
			tctx, tcancel := context.WithTimeout(context.Background(), time.Second)
			_ = SendTest(tctx, n.StoreDir)
			tcancel()
		}
		if i == cycles/2 {
			notifySample(t, "mid")
		}
	}

	// Run Step() — all 240 expired prompts must be pruned while the active
	// prompt created by bk-rs:keep for actor 424242 remains until its TTL.
	n.Step()
	n.mu.Lock()
	activeOnly := len(n.restoreWait) + len(n.quotaWait) + len(n.adminWait) + len(n.packWait)
	n.mu.Unlock()
	if activeOnly != 1 {
		t.Errorf("expected only 1 active unexpired prompt after Step(), got %d", activeOnly)
	}
	// Advance past prompt TTL and run Step() again — all prompts must be gone.
	now = now.Add(time.Hour)
	n.Step()
	n.mu.Lock()
	stalePrompts := len(n.restoreWait) + len(n.quotaWait) + len(n.adminWait) + len(n.packWait)
	if n.bot != nil {
		n.bot.hc.CloseIdleConnections()
	}
	n.mu.Unlock()
	t.Logf("STALE prompts=%d (beforeTTL=%d)", stalePrompts, activeOnly)

	time.Sleep(250 * time.Millisecond)
	g1, ha1, hi1, ho1, rss1 := notifySample(t, "end")
	t.Logf("SOAK delta: goroutines=%+d heapAlloc=%+d heapInuse=%+d heapObjs=%+d vmRSSKiB=%+d",
		g1-g0, int64(ha1)-int64(ha0), int64(hi1)-int64(hi0), int64(ho1)-int64(ho0), int64(rss1)-int64(rss0))
	notifyWriteProfiles(t, "notify")

	if stalePrompts > 0 {
		t.Errorf("expired prompt maps leaked: %d entries remain", stalePrompts)
	}
	if g1-g0 > 4 {
		t.Errorf("goroutine leak detected: start=%d end=%d (delta=%+d)", g0, g1, g1-g0)
	}
}

func LoadConfigOrDefault(n *Notifier) Config {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg
}
