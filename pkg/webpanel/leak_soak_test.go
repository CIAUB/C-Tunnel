package webpanel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/conntest"
	"ctunnel/pkg/sponsor"
	"ctunnel/pkg/tunnel"
)

func wpReadVmRSSKiB() uint64 {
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

func wpSample(t *testing.T, label string) (g int, ha, hi, ho, rss uint64) {
	t.Helper()
	for range 3 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	g = runtime.NumGoroutine()
	ha, hi, ho, rss = ms.HeapAlloc, ms.HeapInuse, ms.HeapObjects, wpReadVmRSSKiB()
	t.Logf("SOAK %-16s: goroutines=%d heapAlloc=%d heapInuse=%d heapObjs=%d vmRSSKiB=%d", label, g, ha, hi, ho, rss)
	return
}

func wpWriteProfiles(t *testing.T, prefix string) {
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

func TestWebPanelLeakSoak(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)

	// Stub sponsor remote endpoints and version API to avoid external calls.
	prevManifest, prevAPI, prevClient, prevLocal := sponsor.ManifestURL, sponsor.AssetsAPIURL, sponsor.HTTPClient, sponsor.LocalAssetsDir
	prevFetch := fetchLatestRelease
	prevRunTest := runMethodTestOnly
	prevMTU := runPathMTU
	t.Cleanup(func() {
		sponsor.ManifestURL, sponsor.AssetsAPIURL, sponsor.HTTPClient, sponsor.LocalAssetsDir = prevManifest, prevAPI, prevClient, prevLocal
		fetchLatestRelease = prevFetch
		runMethodTestOnly = prevRunTest
		runPathMTU = prevMTU
	})

	// Tiny valid 1x1 PNG.
	pngBytes := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
		0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
		0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41,
		0x54, 0x08, 0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00,
		0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xdd, 0x8d,
		0xb0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
		0x44, 0xae, 0x42, 0x60, 0x82,
	}
	sponsorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sponsor.json":
			fmt.Fprintf(w, `{"image":"%s/sponsor.png","link":"https://example.com","title":"test"}`, "http://"+r.Host)
		case "/sponsor.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
		case "/assets":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(sponsorSrv.Close)
	sponsor.ManifestURL = sponsorSrv.URL + "/sponsor.json"
	sponsor.AssetsAPIURL = sponsorSrv.URL + "/assets"
	sponsor.HTTPClient = nil // Exercise default direct transport creation.
	fetchLatestRelease = func() (releaseResponse, error) {
		return releaseResponse{TagName: "v2.2.1", HTMLURL: "https://github.com/CIAUB/C-Tunnel/releases/tag/v2.2.1"}, nil
	}
	runPathMTU = func(context.Context, conntest.Link) int { return 1500 }
	runMethodTestOnly = func(ctx context.Context, link conntest.Link, progress conntest.Progress, only []string) ([]conntest.Result, error) {
		if progress != nil {
			progress([]conntest.Result{{Method: "tcp", Mode: "REVERSE", Sent: 1, Received: 1}})
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(120 * time.Millisecond):
		}
		return []conntest.Result{{Method: "tcp", Mode: "REVERSE", Sent: 3, Received: 3, RTTms: 10, DownMbps: 100, UpMbps: 100}}, nil
	}

	cycles := 60
	if s := os.Getenv("SOAK_CYCLES"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			cycles = n
		}
	}

	// Warmup.
	c.do("GET", "/api/overview", nil)
	c.do("GET", "/api/sponsor", nil)
	c.do("GET", "/api/version", nil)
	_ = sponsor.Refresh(t.TempDir())

	g0, ha0, hi0, ho0, rss0 := wpSample(t, "start")

	// 1. Telemetry + deleted tunnel ping churn + traffic history eviction churn.
	now := time.Now()
	for i := range cycles * 10 {
		name := fmt.Sprintf("tun-%d", i)
		c.server.setPingResult(name, tunnel.PingResult{OK: true, RTTMs: 12})
		views := []tunnelView{{TunnelConfig: catalog.TunnelConfig{Name: name}, Status: tunnel.Status{Service: "active", RxBytes: uint64(i * 100), TxBytes: uint64(i * 200)}}}
		c.server.recordTelemetry(views, now, false)
		now = now.Add(telemetryEvery)
	}
	// Simulate late ping results arriving after tunnels were deleted.
	for i := range cycles * 10 {
		c.server.setPingResult(fmt.Sprintf("deleted-%d", i), tunnel.PingResult{OK: true, RTTMs: 5})
	}
	c.server.recordTelemetry(nil, now.Add(telemetryEvery), false)

	// 2. HTTP polling + login/logout + failed login limiter churn.
	link := conntest.EncodeLink(conntest.Link{Host: "127.0.0.1", UDPPort: 7711, TCPPort: 7712, TokenHex: conntest.NewToken()})
	for i := range cycles {
		res, _ := c.do("GET", "/api/overview?traffic=15", nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("overview %d: %d", i, res.StatusCode)
		}
		c.do("GET", "/api/sponsor", nil)
		c.do("GET", "/api/version", nil)
		// Failed logins across distinct synthetic IPs via Handler directly.
		for j := range 20 {
			req := httptest.NewRequest(http.MethodPost, c.server.config().BasePath+"/api/login", bytes.NewReader([]byte(`{"code":"bad"}`)))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = fmt.Sprintf("10.0.%d.%d:1234", i%250, j%250)
			rw := httptest.NewRecorder()
			c.server.Handler().ServeHTTP(rw, req)
		}
		// Refresh churn against local server (new direct client transport).
		if i%2 == 0 {
			dir := t.TempDir()
			_ = sponsor.Refresh(dir)
		}
	}

	// 3. SSE linktest stream subscribe/disconnect churn (stay within linktest's 8-job TTL cap).
	jobCount := min(6, max(2, cycles/10))
	for i := range jobCount {
		res, out := c.do("POST", "/api/linktest/jobs", map[string]any{
			"link": link, "role": "iran", "mode": "custom", "methods": []string{"tcp"},
		})
		if res.StatusCode != http.StatusAccepted {
			t.Fatalf("linktest start %d: %d %v", i, res.StatusCode, out)
		}
		id, _ := out["test_id"].(string)
		for range 4 {
			sctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			req, _ := http.NewRequestWithContext(sctx, http.MethodGet, c.base+"/api/linktest/jobs/"+id+"/stream", nil)
			req.AddCookie(c.cookie)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			cancel()
		}
		c.do("POST", "/api/linktest/jobs/"+id+"/stop", map[string]any{})
		// Wait briefly for job slot release.
		deadline := time.Now().Add(2 * time.Second)
		for len(c.server.testSlot) > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if i == jobCount/2 {
			wpSample(t, "mid")
		}
	}

	// 4. LocalAssetsDir read churn (simulate large-ish media folder).
	assetDir := t.TempDir()
	big := append(append([]byte(nil), pngBytes...), make([]byte, 512<<10)...)
	for i := range 4 {
		_ = os.WriteFile(filepath.Join(assetDir, fmt.Sprintf("sponsor_%d.png", i)), big, 0o644)
	}
	sponsor.LocalAssetsDir = assetDir
	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	for range 20 {
		_ = sponsor.Load(t.TempDir())
	}
	runtime.ReadMemStats(&msAfter)
	t.Logf("SPONSOR_LOAD_ALLOC bytes=%d", msAfter.TotalAlloc-msBefore.TotalAlloc)
	sponsor.LocalAssetsDir = ""

	// Check telemetry pings map size after deletions.
	c.server.telemetryMu.Lock()
	stalePings := len(c.server.telemetry.pings)
	c.server.telemetryMu.Unlock()
	t.Logf("STALE telemetry.pings=%d limiter.fails=%d", stalePings, func() int {
		c.server.limiter.mu.Lock()
		defer c.server.limiter.mu.Unlock()
		return len(c.server.limiter.fails)
	}())
	// Check catalog import unused warning avoidance.
	_ = catalog.MethodAtlas

	time.Sleep(250 * time.Millisecond)
	g1, ha1, hi1, ho1, rss1 := wpSample(t, "end")
	t.Logf("SOAK delta: goroutines=%+d heapAlloc=%+d heapInuse=%+d heapObjs=%+d vmRSSKiB=%+d",
		g1-g0, int64(ha1)-int64(ha0), int64(hi1)-int64(hi0), int64(ho1)-int64(ho0), int64(rss1)-int64(rss0))
	wpWriteProfiles(t, "webpanel")

	if stalePings > 0 {
		t.Errorf("stale telemetry.pings leaked: %d entries remain after tunnels removed", stalePings)
	}
	if g1-g0 > 4 {
		t.Errorf("goroutine leak detected: start=%d end=%d (delta=%+d)", g0, g1, g1-g0)
	}
}

func TestLoginLimiterPrunesAndCaps(t *testing.T) {
	l := &loginLimiter{fails: map[string]*failure{}}
	past := time.Now().Add(-loginLockout - time.Minute)
	for i := range 300 {
		l.fails[fmt.Sprintf("old-%d", i)] = &failure{count: 1, lastSeen: past}
	}
	for i := range 50 {
		l.fails[fmt.Sprintf("locked-%d", i)] = &failure{count: 0, until: past}
	}
	// Next distinct failure triggers pruning of all expired entries.
	l.fail("fresh-ip")
	l.mu.Lock()
	got := len(l.fails)
	l.mu.Unlock()
	if got != 1 {
		t.Fatalf("expected 1 entry after pruning expired records, got %d", got)
	}
	// Calling blocked() on an expired lockout removes it immediately.
	l.mu.Lock()
	l.fails["exp-lock"] = &failure{count: 0, until: past}
	l.mu.Unlock()
	if d := l.blocked("exp-lock"); d != 0 {
		t.Fatalf("expected 0 lockout duration, got %v", d)
	}
	l.mu.Lock()
	_, stillPresent := l.fails["exp-lock"]
	l.mu.Unlock()
	if stillPresent {
		t.Fatal("expired lockout entry was not deleted by blocked()")
	}
	// Hard cap bounds map even under active flood.
	for i := range maxLoginEntries + 200 {
		l.fail(fmt.Sprintf("active-%d", i))
	}
	l.mu.Lock()
	capped := len(l.fails)
	l.mu.Unlock()
	if capped > maxLoginEntries {
		t.Fatalf("limiter exceeded cap: %d > %d", capped, maxLoginEntries)
	}
}

func TestTrafficHistoryCompactsInPlace(t *testing.T) {
	h := make(trafficHistory)
	start := time.Now()
	for i := range 1000 {
		h.record(start.Add(time.Duration(i)*telemetryEvery), telemetryEvery.Seconds(), 10, 20)
	}
	rows15 := h[15]
	// 15m window at 4s cadence holds ~226 buckets; backing array must not grow linearly to 1000.
	if cap(rows15) > 600 {
		t.Fatalf("trafficHistory[15] backing array grew unbounded: len=%d cap=%d", len(rows15), cap(rows15))
	}
}
