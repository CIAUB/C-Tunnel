package l4

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

type soakSample struct {
	label      string
	goroutines int
	heapAlloc  uint64
	heapInuse  uint64
	heapObjs   uint64
	vmRSSKiB   uint64
}

func readVmRSSKiB() uint64 {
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

func takeSoakSample(label string) soakSample {
	for range 3 {
		runtime.GC()
		time.Sleep(15 * time.Millisecond)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return soakSample{
		label:      label,
		goroutines: runtime.NumGoroutine(),
		heapAlloc:  ms.HeapAlloc,
		heapInuse:  ms.HeapInuse,
		heapObjs:   ms.HeapObjects,
		vmRSSKiB:   readVmRSSKiB(),
	}
}

func writeSoakProfiles(t *testing.T, prefix string) {
	t.Helper()
	dir := os.Getenv("SOAK_PROFILE_DIR")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Logf("profile dir error: %v", err)
		return
	}
	for _, spec := range []struct {
		name string
		kind string
		dbg  int
	}{
		{prefix + "_heap.pb.gz", "heap", 0},
		{prefix + "_goroutine.txt", "goroutine", 2},
	} {
		f, err := os.Create(filepath.Join(dir, spec.name))
		if err != nil {
			t.Logf("create profile %s: %v", spec.name, err)
			continue
		}
		if spec.kind == "heap" {
			_ = pprof.WriteHeapProfile(f)
		} else {
			_ = pprof.Lookup(spec.kind).WriteTo(f, spec.dbg)
		}
		_ = f.Close()
	}
}

func startL4Pair(t *testing.T, transport string, target int, streamTLS bool, identity, pin string) (fwd int, stop func()) {
	t.Helper()
	tunPort, fwdPort := freePort(t), freePort(t)
	for fwdPort == tunPort {
		fwdPort = freePort(t)
	}
	iran := Config{
		Role:      "iran",
		Transport: transport,
		Port:      tunPort,
		Token:     testToken,
		Forwards:  []Forward{{Listen: fwdPort, Target: target}},
		Profile:   catalog.ProfileEco,
		Pool:      2,
		Conns:     1,
		StreamTLS: streamTLS,
	}
	kharej := Config{
		Role:      "kharej",
		Transport: transport,
		Port:      tunPort,
		RemoteIP:  "127.0.0.1",
		Token:     testToken,
		Profile:   catalog.ProfileEco,
		Pool:      2,
		Conns:     1,
		StreamTLS: streamTLS,
	}
	if streamTLS {
		iran.StreamIdentityPath = identity
		kharej.StreamPin = pin
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	var readyOnce sync.Once
	iran.OnReady = func() { readyOnce.Do(func() { close(ready) }) }
	st := &Stats{}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = Run(ctx, iran, st)
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatalf("%s iran did not become ready", transport)
	}
	go func() {
		defer wg.Done()
		_ = Run(ctx, kharej, nil)
	}()

	deadline := time.Now().Add(10 * time.Second)
	for st.Links.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st.Links.Load() == 0 {
		cancel()
		wg.Wait()
		t.Fatalf("%s did not establish link", transport)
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

func churnTCPAndUDP(t *testing.T, fwd int, cycles int, doUDP bool) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", fwd)
	payload := bytes.Repeat([]byte("CTUNNEL-SOAK-"), 64) // 832 bytes
	reply := make([]byte, len(payload))
	for i := range cycles {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("tcp dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(payload); err != nil {
			_ = c.Close()
			t.Fatalf("tcp write %d: %v", i, err)
		}
		if _, err := io.ReadFull(c, reply); err != nil {
			_ = c.Close()
			t.Fatalf("tcp read %d: %v", i, err)
		}
		_ = c.Close()

		if doUDP {
			uc, err := net.DialTimeout("udp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("udp dial %d: %v", i, err)
			}
			_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
			msg := []byte(fmt.Sprintf("udp-%d", i))
			_, _ = uc.Write(msg)
			buf := make([]byte, 2048)
			_, _ = uc.Read(buf)
			_ = uc.Close()
		}
	}
}

func soakScale(def int) int {
	if s := os.Getenv("SOAK_CYCLES"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func TestL4LeakSoak(t *testing.T) {
	target := services(t)
	identity, pin := testStreamIdentity(t)

	transports := []struct {
		name      string
		transport string
		streamTLS bool
		udp       bool
	}{
		{"atlas", catalog.MethodAtlas, true, true},
		{"helios", catalog.MethodHelios, true, true},
		{"faketcp", catalog.MethodFakeTCP, false, true},
		{"wsmux", "wsmux", false, true},
		{"wssmux-tls", "wssmux", true, true},
		{"ws", "ws", false, false},
		{"wss", "wss", false, false},
		{"quicgram", catalog.MethodQUICDatagram, true, true},
		{"game-udp", "game-udp", false, true},
		{"game-fec", "game-fec", false, true},
		{"game-dup", "game-dup", false, true},
		{"game-kcp", "game-kcp", false, true},
	}

	cycles := soakScale(24)
	reconnects := soakScale(3)

	// Warm up Go runtime and shared pools once before baseline measurement.
	for _, tc := range transports {
		fwd, stop := startL4Pair(t, tc.transport, target, tc.streamTLS, identity, pin)
		churnTCPAndUDP(t, fwd, 4, tc.udp)
		stop()
	}
	time.Sleep(300 * time.Millisecond)

	start := takeSoakSample("start")
	t.Logf("SOAK %s: goroutines=%d heapAlloc=%d heapInuse=%d heapObjs=%d vmRSSKiB=%d",
		start.label, start.goroutines, start.heapAlloc, start.heapInuse, start.heapObjs, start.vmRSSKiB)

	var mid soakSample
	half := len(transports) / 2
	for idx, tc := range transports {
		gBefore := runtime.NumGoroutine()
		for r := range reconnects {
			_ = r
			fwd, stop := startL4Pair(t, tc.transport, target, tc.streamTLS, identity, pin)
			churnTCPAndUDP(t, fwd, cycles, tc.udp)
			stop()
		}
		time.Sleep(100 * time.Millisecond)
		s := takeSoakSample(tc.name)
		t.Logf("SOAK %-12s: goroutines=%d (delta=%+d) heapAlloc=%d heapInuse=%d heapObjs=%d vmRSSKiB=%d",
			s.label, s.goroutines, s.goroutines-gBefore, s.heapAlloc, s.heapInuse, s.heapObjs, s.vmRSSKiB)
		if idx == half-1 {
			mid = s
		}
	}

	// Give short timers a brief moment to settle, then snapshot end.
	time.Sleep(300 * time.Millisecond)
	end := takeSoakSample("end")
	t.Logf("SOAK %s: goroutines=%d (delta=%+d) heapAlloc=%d (delta=%+d) heapInuse=%d (delta=%+d) heapObjs=%d (delta=%+d) vmRSSKiB=%d (delta=%+d)",
		end.label,
		end.goroutines, end.goroutines-start.goroutines,
		end.heapAlloc, int64(end.heapAlloc)-int64(start.heapAlloc),
		end.heapInuse, int64(end.heapInuse)-int64(start.heapInuse),
		end.heapObjs, int64(end.heapObjs)-int64(start.heapObjs),
		end.vmRSSKiB, int64(end.vmRSSKiB)-int64(start.vmRSSKiB))
	t.Logf("SOAK SUMMARY mid_g=%d start_g=%d end_g=%d", mid.goroutines, start.goroutines, end.goroutines)
	writeSoakProfiles(t, "l4")

	// Guard against runaway goroutine leaks across full reconnect+churn cycles.
	if end.goroutines-start.goroutines > 4 {
		t.Errorf("goroutine leak detected: start=%d mid=%d end=%d (delta=%+d)",
			start.goroutines, mid.goroutines, end.goroutines, end.goroutines-start.goroutines)
	}
}
