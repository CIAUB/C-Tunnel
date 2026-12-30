//go:build stress

package stress

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var (
	flagPprofDir = flag.String("stress.pprof-dir", "", "directory to write per-engine pprof profiles")
	flagScale    = flag.Float64("stress.scale", 1.0, "concurrency scale factor (e.g. 0.05 for quick smoke)")
	flagDrain    = flag.Duration("stress.drain", 20*time.Second, "Phase 4 post-traffic drain duration")
	flagSoak     = flag.Duration("stress.soak", 15*time.Second, "Phase 2 sustained throughput soak duration")
	flagChaos    = flag.Duration("stress.chaos", 12*time.Second, "Phase 3 hostile chaos duration")
	flagStrict   = flag.Bool("stress.strict", false, "fail test immediately on any P0 threshold breach")
)

const (
	p0GoroutineSlack = 2
	p0FDSlack        = 2
	p0HeapSlackBytes = 15 * 1024 * 1024
	p0IdleCPUPct     = 1.0
	p0GCCPUFrac      = 0.12
	mib              = 1024.0 * 1024.0
)

func TestMain(m *testing.M) {
	if !flag.Parsed() {
		flag.Parse()
	}
	if *flagPprofDir != "" {
		if err := os.MkdirAll(*flagPprofDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "stress: mkdir pprof-dir: %v\n", err)
			os.Exit(1)
		}
		runtime.SetMutexProfileFraction(10)
		runtime.SetBlockProfileRate(10000)
		// Warm up Go's mutex/block profiler hash tables once before the first
		// test baseline snapshot so the one-time allocation is not blamed on it.
		warmProfilerTables()
	}
	os.Exit(m.Run())
}

func warmProfilerTables() {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 64 {
		ready := make(chan struct{})
		mu.Lock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			close(ready)
			mu.Lock()
			mu.Unlock()
		}()
		<-ready
		runtime.Gosched()
		time.Sleep(50 * time.Microsecond)
		mu.Unlock()
		wg.Wait()
	}
}

func scaledCount(base, minVal int) int {
	scale := *flagScale
	if scale <= 0 {
		scale = 1.0
	}
	n := int(math.Round(float64(base) * scale))
	if n < minVal {
		return minVal
	}
	return n
}

func sanitizeName(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func readOpenFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func readVmRSSBytes() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kib, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil {
					return kib * 1024
				}
			}
			break
		}
	}
	return 0
}

func readCPUTime() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond +
		time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
}

func readGCMetrics() (gcCPU, totalCPU time.Duration) {
	samples := []metrics.Sample{
		{Name: "/cpu/classes/gc/total:cpu-seconds"},
		{Name: "/cpu/classes/total:cpu-seconds"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindFloat64 {
		gcCPU = time.Duration(samples[0].Value.Float64() * float64(time.Second))
	}
	if samples[1].Value.Kind() == metrics.KindFloat64 {
		totalCPU = time.Duration(samples[1].Value.Float64() * float64(time.Second))
	}
	return gcCPU, totalCPU
}

type runtimeSnap struct {
	Goroutines    int
	OpenFDs       int
	HeapInuse     uint64
	HeapAlloc     uint64
	TotalAlloc    uint64
	NumGC         uint32
	PauseTotalNs  uint64
	GCCPUFraction float64
	VmRSS         uint64
	CPUTime       time.Duration
	MetricGCCPU   time.Duration
	MetricTotCPU  time.Duration
	Wall          time.Time
}

func snapshotRuntime() runtimeSnap {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	gcCPU, totCPU := readGCMetrics()
	return runtimeSnap{
		Goroutines:    runtime.NumGoroutine(),
		OpenFDs:       readOpenFDs(),
		HeapInuse:     ms.HeapInuse,
		HeapAlloc:     ms.HeapAlloc,
		TotalAlloc:    ms.TotalAlloc,
		NumGC:         ms.NumGC,
		PauseTotalNs:  ms.PauseTotalNs,
		GCCPUFraction: ms.GCCPUFraction,
		VmRSS:         readVmRSSBytes(),
		CPUTime:       readCPUTime(),
		MetricGCCPU:   gcCPU,
		MetricTotCPU:  totCPU,
		Wall:          time.Now(),
	}
}

func settledSnapshot() runtimeSnap {
	runtime.GC()
	runtime.GC()
	debug.FreeOSMemory()
	time.Sleep(50 * time.Millisecond)
	return snapshotRuntime()
}

func measureIdleCPU(d time.Duration) (float64, runtimeSnap) {
	if d <= 0 {
		return 0, snapshotRuntime()
	}
	t0 := time.Now()
	cpu0 := readCPUTime()
	time.Sleep(d)
	wall := time.Since(t0)
	cpu1 := readCPUTime()
	snap := snapshotRuntime()
	if wall <= 0 {
		return 0, snap
	}
	return float64(cpu1-cpu0) / float64(wall) * 100.0, snap
}

func windowGCCPUFraction(start, end runtimeSnap) float64 {
	totDelta := end.MetricTotCPU - start.MetricTotCPU
	gcDelta := end.MetricGCCPU - start.MetricGCCPU
	if totDelta > 0 && gcDelta >= 0 {
		return float64(gcDelta) / float64(totDelta)
	}
	wall := end.Wall.Sub(start.Wall)
	if wall > 0 && end.PauseTotalNs >= start.PauseTotalNs {
		return float64(end.PauseTotalNs-start.PauseTotalNs) / float64(wall)
	}
	return end.GCCPUFraction
}

// localDialer rotates source addresses across loopback aliases 127.0.0.2..127.0.0.20
// so thousands of concurrent connections and high churn avoid EADDRNOTAVAIL.
func localDialer(idx int, timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(2+(idx%19)))},
	}
}

func localUDPAddr(idx int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, byte(2+(idx%19)))}
}

func localDialerWithIPs(ips []net.IP, idx int, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if len(ips) > 0 {
		d.LocalAddr = &net.TCPAddr{IP: ips[idx%len(ips)]}
	} else {
		d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(2+(idx%19)))}
	}
	return d
}

type profileSession struct {
	prefix  string
	cpuFile *os.File
}

func startProfiles(t *testing.T, label string) *profileSession {
	t.Helper()
	if *flagPprofDir == "" {
		return nil
	}
	p := &profileSession{prefix: filepath.Join(*flagPprofDir, sanitizeName(label))}
	f, err := os.Create(p.prefix + "-cpu.pprof")
	if err != nil {
		t.Logf("pprof create cpu %s: %v", label, err)
		return p
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		_ = f.Close()
		t.Logf("pprof start cpu %s: %v", label, err)
		return p
	}
	p.cpuFile = f
	return p
}

func (p *profileSession) stopCPU() {
	if p == nil || p.cpuFile == nil {
		return
	}
	pprof.StopCPUProfile()
	_ = p.cpuFile.Close()
	p.cpuFile = nil
}

func (p *profileSession) writeHeapPeak(t *testing.T) {
	t.Helper()
	if p == nil {
		return
	}
	writeProfileFile(t, p.prefix+"-heap-peak.pprof", func(f *os.File) error {
		return pprof.Lookup("heap").WriteTo(f, 0)
	})
}

func (p *profileSession) writePost(t *testing.T) {
	t.Helper()
	if p == nil {
		return
	}
	writeProfileFile(t, p.prefix+"-heap-post.pprof", func(f *os.File) error {
		return pprof.Lookup("heap").WriteTo(f, 0)
	})
	writeProfileFile(t, p.prefix+"-goroutine-post.pprof", func(f *os.File) error {
		return pprof.Lookup("goroutine").WriteTo(f, 2)
	})
	writeProfileFile(t, p.prefix+"-mutex.pprof", func(f *os.File) error {
		return pprof.Lookup("mutex").WriteTo(f, 0)
	})
	writeProfileFile(t, p.prefix+"-block.pprof", func(f *os.File) error {
		return pprof.Lookup("block").WriteTo(f, 0)
	})
}

func writeProfileFile(t *testing.T, path string, fn func(*os.File) error) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Logf("pprof create %s: %v", path, err)
		return
	}
	if err := fn(f); err != nil {
		t.Logf("pprof write %s: %v", path, err)
	}
	_ = f.Close()
}

type peakTracker struct {
	stop     chan struct{}
	wg       sync.WaitGroup
	maxHeap  atomic.Uint64
	maxRSS   atomic.Uint64
	stopOnce sync.Once
}

func startPeakTracker() *peakTracker {
	pt := &peakTracker{stop: make(chan struct{})}
	pt.sample()
	pt.wg.Add(1)
	go func() {
		defer pt.wg.Done()
		tk := time.NewTicker(500 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-pt.stop:
				return
			case <-tk.C:
				pt.sample()
			}
		}
	}()
	return pt
}

func (pt *peakTracker) sample() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	for {
		cur := pt.maxHeap.Load()
		if ms.HeapInuse <= cur || pt.maxHeap.CompareAndSwap(cur, ms.HeapInuse) {
			break
		}
	}
	rss := readVmRSSBytes()
	for {
		cur := pt.maxRSS.Load()
		if rss <= cur || pt.maxRSS.CompareAndSwap(cur, rss) {
			break
		}
	}
}

func (pt *peakTracker) finish() (maxHeap, maxRSS uint64) {
	pt.stopOnce.Do(func() { close(pt.stop) })
	pt.wg.Wait()
	pt.sample()
	return pt.maxHeap.Load(), pt.maxRSS.Load()
}

type stressResult struct {
	Name             string   `json:"name"`
	Mode             string   `json:"mode"`
	TargetConns      int      `json:"target_conns"`
	PeakConns        int64    `json:"peak_conns"`
	ThroughputMiBS   float64  `json:"throughput_mibs"`
	PPS              float64  `json:"pps"`
	CPUPct           float64  `json:"cpu_pct"`
	CPUPer100MiBS    float64  `json:"cpu_per_100mibs"`
	AllocMiBSSec     float64  `json:"alloc_mibs_sec"`
	GCCPUFrac        float64  `json:"gc_cpu_frac"`
	PeakHeapInuseMiB float64  `json:"peak_heap_inuse_mib"`
	PeakRSSMiB       float64  `json:"peak_rss_mib"`
	IdleCPUPct       float64  `json:"idle_cpu_pct"`
	IdleGoroutines   int      `json:"idle_goroutines"`
	IdleFDs          int      `json:"idle_fds"`
	IdleHeapInuseMiB float64  `json:"idle_heap_inuse_mib"`
	BaseGoroutines   int      `json:"base_goroutines"`
	PostGoroutines   int      `json:"post_goroutines"`
	GoroutineDelta   int      `json:"goroutine_delta"`
	BaseFDs          int      `json:"base_fds"`
	PostFDs          int      `json:"post_fds"`
	FDDelta          int      `json:"fd_delta"`
	BaseHeapMiB      float64  `json:"base_heap_mib"`
	PostHeapMiB      float64  `json:"post_heap_mib"`
	HeapDeltaMiB     float64  `json:"heap_delta_mib"`
	PostRSSMiB       float64  `json:"post_rss_mib"`
	Verdict          string   `json:"verdict"`
	Failures         []string `json:"failures"`
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

func evaluateAndReport(
	t *testing.T,
	name, mode string,
	targetConns int,
	peakConns int64,
	throughputMiBS, pps float64,
	activeStart, activeEnd runtimeSnap,
	peakHeap, peakRSS uint64,
	idleCPU float64,
	idleSnap runtimeSnap,
	baseSnap, postSnap runtimeSnap,
	extraFailures []string,
) {
	t.Helper()
	wall := activeEnd.Wall.Sub(activeStart.Wall)
	cpuPct := 0.0
	allocMiBSSec := 0.0
	if wall > 0 {
		cpuPct = float64(activeEnd.CPUTime-activeStart.CPUTime) / float64(wall) * 100.0
		if activeEnd.TotalAlloc >= activeStart.TotalAlloc {
			allocMiBSSec = float64(activeEnd.TotalAlloc-activeStart.TotalAlloc) / mib / wall.Seconds()
		}
	}
	cpuPer100 := 0.0
	if throughputMiBS > 0 {
		cpuPer100 = cpuPct / throughputMiBS * 100.0
	}
	gcFrac := windowGCCPUFraction(activeStart, activeEnd)
	gcPausePct := 0.0
	if wall > 0 && activeEnd.PauseTotalNs >= activeStart.PauseTotalNs {
		gcPausePct = float64(activeEnd.PauseTotalNs-activeStart.PauseTotalNs) / float64(wall) * 100.0
	}

	gDelta := postSnap.Goroutines - baseSnap.Goroutines
	fdDelta := 0
	if baseSnap.OpenFDs >= 0 && postSnap.OpenFDs >= 0 {
		fdDelta = postSnap.OpenFDs - baseSnap.OpenFDs
	}
	heapDeltaBytes := int64(postSnap.HeapInuse) - int64(baseSnap.HeapInuse)

	failures := append([]string(nil), extraFailures...)
	if postSnap.Goroutines > baseSnap.Goroutines+p0GoroutineSlack {
		failures = append(failures, fmt.Sprintf("goroutine-leak(+%d)", gDelta))
	}
	if baseSnap.OpenFDs >= 0 && postSnap.OpenFDs >= 0 && postSnap.OpenFDs > baseSnap.OpenFDs+p0FDSlack {
		failures = append(failures, fmt.Sprintf("fd-leak(+%d)", fdDelta))
	}
	if heapDeltaBytes > p0HeapSlackBytes {
		failures = append(failures, fmt.Sprintf("heap-leak(+%.2fMiB)", float64(heapDeltaBytes)/mib))
	}
	if idleCPU > p0IdleCPUPct {
		failures = append(failures, fmt.Sprintf("idle-cpu(%.2f%%)", idleCPU))
	}
	if gcFrac > p0GCCPUFrac {
		failures = append(failures, fmt.Sprintf("gc-death-spiral(%.4f)", gcFrac))
	}

	verdict := "PASS"
	if len(failures) > 0 {
		verdict = "FAIL"
	} else {
		failures = []string{}
	}

	res := stressResult{
		Name:             name,
		Mode:             mode,
		TargetConns:      targetConns,
		PeakConns:        peakConns,
		ThroughputMiBS:   round2(throughputMiBS),
		PPS:              round2(pps),
		CPUPct:           round2(cpuPct),
		CPUPer100MiBS:    round2(cpuPer100),
		AllocMiBSSec:     round2(allocMiBSSec),
		GCCPUFrac:        round4(gcFrac),
		PeakHeapInuseMiB: round2(float64(peakHeap) / mib),
		PeakRSSMiB:       round2(float64(peakRSS) / mib),
		IdleCPUPct:       round2(idleCPU),
		IdleGoroutines:   idleSnap.Goroutines,
		IdleFDs:          idleSnap.OpenFDs,
		IdleHeapInuseMiB: round2(float64(idleSnap.HeapInuse) / mib),
		BaseGoroutines:   baseSnap.Goroutines,
		PostGoroutines:   postSnap.Goroutines,
		GoroutineDelta:   gDelta,
		BaseFDs:          baseSnap.OpenFDs,
		PostFDs:          postSnap.OpenFDs,
		FDDelta:          fdDelta,
		BaseHeapMiB:      round2(float64(baseSnap.HeapInuse) / mib),
		PostHeapMiB:      round2(float64(postSnap.HeapInuse) / mib),
		HeapDeltaMiB:     round2(float64(heapDeltaBytes) / mib),
		PostRSSMiB:       round2(float64(postSnap.VmRSS) / mib),
		Verdict:          verdict,
		Failures:         failures,
	}

	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal stress result: %v", err)
	}
	t.Logf("STRESS_RESULT %s", raw)
	t.Logf("GC_DETAIL name=%s mode=%s numGC=%d->%d gcPausePct=%.3f%% memstatsGCCPU=%.4f",
		name, mode, activeStart.NumGC, activeEnd.NumGC, gcPausePct, activeEnd.GCCPUFraction)

	if verdict == "FAIL" {
		msg := fmt.Sprintf("VERDICT: FAIL [P0: %s] name=%s mode=%s", strings.Join(failures, ", "), name, mode)
		t.Logf("%s", msg)
		if *flagStrict {
			t.Errorf("%s", msg)
		}
	}
}

func updateMax(dst *atomic.Int64, val int64) {
	for {
		cur := dst.Load()
		if val <= cur || dst.CompareAndSwap(cur, val) {
			return
		}
	}
}

func waitWGTimeout(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}
