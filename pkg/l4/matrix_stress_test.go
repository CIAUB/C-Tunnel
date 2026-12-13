//go:build stress && linux

package l4

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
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
	"sync/atomic"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/hostip"
)

type stressResources struct {
	goroutines, fds int
	heap, allocs    uint64
}

func stressSnapshot(t *testing.T) stressResources {
	t.Helper()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return stressResources{runtime.NumGoroutine(), len(files), mem.HeapAlloc, mem.Mallocs}
}

// Start one end and return a stop function that waits for Run to unwind.
func stressPeer(t *testing.T, cfg Config, stats *Stats) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan struct{}), make(chan struct{})
	var result error
	cfg.OnReady = func() { close(ready) }
	go func() { defer close(done); result = Run(ctx, cfg, stats) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case <-done:
			if result != nil {
				t.Errorf("stop %s: %v", cfg.Role, result)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("stop timeout %s", cfg.Role)
		}
	})
	t.Cleanup(stop)
	select {
	case <-ready:
	case <-done:
		t.Fatalf("start %s: %v", cfg.Role, result)
	case <-time.After(10 * time.Second):
		t.Fatalf("start timeout %s", cfg.Role)
	}
	return stop
}

func stressEcho(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(90 * time.Second))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return ln.Addr().(*net.TCPAddr).Port
}

var errStressIntegrity = errors.New("invalid forward contents")

func stressOpen(host string, port int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		return nil, err
	}

	c.SetDeadline(time.Now().Add(15 * time.Second))
	source := c.LocalAddr().(*net.TCPAddr)
	dest := c.RemoteAddr().(*net.TCPAddr)
	src, dst := source.IP.To4(), dest.IP.To4()
	family := byte(0x11)
	if src == nil {
		src, dst = source.IP.To16(), dest.IP.To16()
		family = 0x21
	}
	header := []byte("\r\n\r\n\x00\r\nQUIT\n")
	header = append(header, 0x21, family, 0, byte(2*len(src)+4))
	header = append(header, src...)
	header = append(header, dst...)
	header = binary.BigEndian.AppendUint16(header, uint16(source.Port))
	header = binary.BigEndian.AppendUint16(header, uint16(dest.Port))
	got := make([]byte, len(header))
	if _, err := io.ReadFull(c, got); err != nil {
		c.Close()
		return nil, fmt.Errorf("header: %w", err)
	}
	if !bytes.Equal(got, header) {
		c.Close()
		return nil, fmt.Errorf("%w: header %x want %x", errStressIntegrity, got, header)
	}
	return c, nil
}

func stressExchange(host string, port int, payload []byte) error {
	c, err := stressOpen(host, port)
	if err != nil {
		return err
	}
	defer c.Close()
	return stressPayload(c, payload, make([]byte, len(payload)))
}

func stressPayload(c net.Conn, payload, got []byte) error {
	if _, err := c.Write(payload); err != nil {
		return err
	}

	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("%w: corrupted payload", errStressIntegrity)
	}
	return nil
}

// Run in an isolated network namespace with lo up and 127.0.0.2/32
// assigned to lo for the raw PCK carrier. No external routes are needed.
func TestStressProxyMatrix(t *testing.T) {
	for _, m := range catalog.Methods {
		if !m.L4() && !m.SupportsNoInterface() {
			continue
		}
		for _, direct := range []bool{false, true} {
			for _, secure := range []bool{false, true} {
				if secure && !(catalog.TunnelConfig{Method: m.Name}).SupportsStreamTLS() || !secure && m.Name == catalog.MethodQUICDatagram {
					continue
				}
				name := fmt.Sprintf("%s/direct=%t/tls=%t", m.Name, direct, secure)
				t.Run(name, func(t *testing.T) { stressMode(t, m.Name, name, direct, secure, stressLoadEpoch) })
			}
		}
	}
}

const stressWorkers = 32

func stressTrackResources(t *testing.T, method, name string) {
	runtime.GC()
	baseline := stressSnapshot(t)
	t.Cleanup(func() {
		runtime.GC()
		immediate := stressSnapshot(t)
		links := map[string]int{}
		files, _ := os.ReadDir("/proc/self/fd")
		for _, f := range files {
			link, err := os.Readlink(filepath.Join("/proc/self/fd", f.Name()))
			if err == nil {
				kind, _, typed := strings.Cut(link, ":")
				if !typed {
					kind = "file"
				}
				links[kind]++
			}
		}
		if method == "udp" {
			time.Sleep(kcpLinger)
		}
		time.Sleep(250 * time.Millisecond)
		runtime.GC()
		runtime.GC()
		after := stressSnapshot(t)
		if after.goroutines > baseline.goroutines || after.fds > baseline.fds {
			time.Sleep(2 * time.Second)
			runtime.GC()
			after = stressSnapshot(t)
			if after.goroutines > baseline.goroutines {
				var stacks bytes.Buffer
				if err := pprof.Lookup("goroutine").WriteTo(&stacks, 1); err == nil {
					t.Logf("settled goroutine stacks %s:\n%s", name, stacks.String())
				}
			}
		}
		t.Logf("FDDETAIL %s immediate=%d types=%v settled=%d", name, immediate.fds, links, after.fds)
		t.Logf("RESOURCE %s goroutines=%d/%d fd=%d/%d heap=%d/%d", name, baseline.goroutines, after.goroutines, baseline.fds, after.fds, baseline.heap, after.heap)
	})
}

func stressFixture(t *testing.T, method string, direct, secure, ipv6 bool, pool int) (listener, dialer Config, forward int) {
	target := stressEcho(t)
	carrier := freePort(t)
	forward = freePort(t)
	for forward == carrier {
		forward = freePort(t)
	}
	base := Config{Transport: method, Direct: direct, Port: carrier, Token: testToken, Pool: pool, Conns: 2, SendRealClientIP: true, StreamTLS: secure}
	ir, kh := base, base
	ir.Role, kh.Role = "iran", "kharej"
	ir.Forwards = []Forward{{Listen: forward, Target: target}}
	listener, dialer = ir, kh
	if direct {
		listener, dialer = kh, ir
	}
	dialer.RemoteIP = "127.0.0.1"
	if method == "pck" || ipv6 {
		// Give the two raw packet sockets distinct source addresses on lo.
		listener.LocalIP, listener.RemoteIP = "127.0.0.1", "127.0.0.2"
		if ipv6 {
			listener.LocalIP, listener.RemoteIP = "2001:db8::1", "2001:db8::2"
		}
		dialer.LocalIP, dialer.RemoteIP = listener.RemoteIP, listener.LocalIP
		listener.Path, _ = hostip.ParsePath(listener.LocalIP, listener.RemoteIP)
		dialer.Path, _ = hostip.ParsePath(dialer.LocalIP, dialer.RemoteIP)
	}
	if secure {
		listener.StreamIdentityPath, dialer.StreamPin = testStreamIdentity(t)
	}
	return listener, dialer, forward
}

func stressMode(t *testing.T, method, name string, direct, secure bool, load func(*testing.T, string, int, int)) {
	stressTrackResources(t, method, name)
	listener, dialer, forward := stressFixture(t, method, direct, secure, false, stressWorkers)
	var listenerStats, dialerStats Stats
	stressPeer(t, listener, &listenerStats)
	stop := stressPeer(t, dialer, &dialerStats)
	for epoch := 0; epoch < 2; epoch++ {
		if epoch == 1 {
			stop()
			stressPeer(t, dialer, &dialerStats)
		}
		deadline := time.Now().Add(12 * time.Second)
		if !Mux(method) {
			for listenerStats.Links.Load() < stressWorkers {
				if time.Now().After(deadline) {
					t.Fatalf("pool has %d of %d ready", listenerStats.Links.Load(), stressWorkers)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		for {
			err := stressExchange("127.0.0.1", forward, []byte("ready"))
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("epoch %d readiness: %v", epoch, err)
			}
			time.Sleep(40 * time.Millisecond)
		}
		load(t, name, forward, epoch)
	}
}

func stressLoadEpoch(t *testing.T, name string, forward, epoch int) {
	const workers, rounds, size = stressWorkers, 4, 64 << 10
	start := stressSnapshot(t)
	begin := time.Now()
	errs := make(chan error, workers*rounds)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := bytes.Repeat([]byte{byte(w)}, size)
			for r := 0; r < rounds; r++ {
				body[0] = byte(r)
				host := "127.0.0.1"
				if w%2 == 1 {
					host = "::1"
				}
				if err := stressExchange(host, forward, body); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(begin)
	close(errs)
	end := stressSnapshot(t)
	failures := len(errs)
	total := (workers*rounds - failures) * size * 2
	rate := float64(total) / (1 << 20) / elapsed.Seconds()
	t.Logf("LOAD %s epoch=%d workers=%d attempts=%d failures=%d bytes=%d seconds=%.6f MiBps=%.3f allocs=%d", name, epoch, workers, workers*rounds, failures, total, elapsed.Seconds(), rate, end.allocs-start.allocs)
	if err := <-errs; err != nil {
		t.Errorf("epoch %d first failure: %v", epoch, err)
	}
}

// Keep clients running while both ends are stopped and restarted on alternate
// loopback addresses with a different carrier, then restore the primary.
func TestStressCarrierSwitch(t *testing.T) {
	const workers = 16
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprintf("direct=%t", direct), func(t *testing.T) {
			target := stressEcho(t)
			forward, carrier := freePort(t), freePort(t)
			for carrier == forward {
				carrier = freePort(t)
			}
			start := func(method, iranIP, kharejIP string) func() {
				base := Config{Port: carrier, Direct: direct, Transport: method, Token: testToken, Pool: 4, Conns: 2, SendRealClientIP: true}
				ir, kh := base, base
				ir.Role, kh.Role = "iran", "kharej"
				ir.LocalIP, ir.RemoteIP = iranIP, kharejIP
				kh.LocalIP, kh.RemoteIP = kharejIP, iranIP
				ir.Path, _ = hostip.ParsePath(iranIP, kharejIP)
				kh.Path, _ = hostip.ParsePath(kharejIP, iranIP)
				ir.Forwards = []Forward{{Listen: forward, Target: target}}
				first, second := ir, kh
				if direct {
					first, second = kh, ir
				}
				stopA := stressPeer(t, first, nil)
				stopB := stressPeer(t, second, nil)
				return func() { stopB(); stopA() }
			}
			stop := start("tcpmux", "127.0.0.11", "127.0.0.12")
			var successes, failures, integrityErrors atomic.Uint64
			ctx, cancel := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			defer func() { cancel(); wg.Wait() }()
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					body := bytes.Repeat([]byte{byte(w)}, 32<<10)
					for ctx.Err() == nil {
						if err := stressExchange("127.0.0.1", forward, body); err != nil {
							failures.Add(1)
							if errors.Is(err, errStressIntegrity) {
								integrityErrors.Add(1)
							}
							time.Sleep(15 * time.Millisecond)
						} else {
							successes.Add(1)
						}
					}
				}()
			}
			for _, stage := range []string{"primary", "backup", "restore"} {
				before, failedBefore := successes.Load(), failures.Load()
				begin := time.Now()
				switch stage {
				case "backup":
					stop()
					stop = start("udpmux", "127.0.0.21", "127.0.0.22")
				case "restore":
					stop()
					stop = start("tcpmux", "127.0.0.11", "127.0.0.12")
				}
				// After the switch has completed, previous streams cannot satisfy this threshold.
				live := successes.Load()
				for successes.Load()-live < 128 {
					if time.Since(begin) > 30*time.Second {
						t.Fatalf("%s recovery timed out: success=%d errors=%d", stage, successes.Load()-before, failures.Load()-failedBefore)
					}
					time.Sleep(10 * time.Millisecond)
				}
				t.Logf("SWITCH direct=%t stage=%s workers=%d success=%d interrupted=%d elapsed=%s", direct, stage, workers, successes.Load()-before, failures.Load()-failedBefore, time.Since(begin))
			}
			cancel()
			wg.Wait()
			if n := integrityErrors.Load(); n != 0 {
				t.Errorf("%d corrupt exchanges", n)
			}
			stop()
		})
	}
}

// Confirm simultaneous open connections and measure a sustained encrypted
// stream workload, without adding dialing or backend connection churn.
func TestStressSustained(t *testing.T) {
	for _, direct := range []bool{false, true} {
		name := fmt.Sprintf("tcpmux/direct=%t/tls=true", direct)
		t.Run(name, func(t *testing.T) { stressMode(t, "tcpmux", name, direct, true, stressSustainedEpoch) })
	}
}

func stressSustainedEpoch(t *testing.T, name string, port, epoch int) {
	const window = 15 * time.Second
	var peers []net.Conn
	defer func() {
		for _, peer := range peers {
			peer.Close()
		}
	}()
	for i := 0; i < stressWorkers; i++ {
		host := "127.0.0.1"
		if i%2 != 0 {
			host = "::1"
		}
		c, err := stressOpen(host, port)
		if err != nil {
			t.Fatalf("open stream %d: %v", i, err)
		}
		peers = append(peers, c)
	}
	var transferred atomic.Uint64
	var wg sync.WaitGroup
	start := time.Now()
	until := start.Add(window)
	for i, c := range peers {
		c.SetDeadline(until.Add(10 * time.Second))
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := bytes.Repeat([]byte{byte(i)}, 32<<10)
			echo := make([]byte, len(body))
			for time.Now().Before(until) {
				body[0]++
				if err := stressPayload(c, body, echo); err != nil {
					t.Errorf("stream %d: %v", i, err)
					return
				}
				transferred.Add(uint64(2 * len(body)))
			}
		}()
	}
	wg.Wait()
	duration := time.Since(start)
	t.Logf("SUSTAINED %s epoch=%d simultaneously_open=%d bytes=%d elapsed=%.6f MiBps=%.3f", name, epoch, len(peers), transferred.Load(), duration.Seconds(), float64(transferred.Load())/(1<<20)/duration.Seconds())
}

// Assign 2001:db8::1/128 and 2001:db8::2/128 to lo inside the isolated
// namespace. Strict path binding makes a fallback to IPv4 impossible.
func TestStressIPv6Carriers(t *testing.T) {
	for _, method := range catalog.Methods {
		if method.Name == "pck" || (!method.L4() && !method.SupportsNoInterface()) {
			continue
		}
		for _, direct := range []bool{false, true} {
			for _, secure := range []bool{false, true} {
				if secure && !(catalog.TunnelConfig{Method: method.Name}).SupportsStreamTLS() || !secure && method.Name == catalog.MethodQUICDatagram {
					continue
				}
				name := fmt.Sprintf("%s/direct=%t/tls=%t", method.Name, direct, secure)
				t.Run(name, func(t *testing.T) {
					listener, dialer, port := stressFixture(t, method.Name, direct, secure, true, 2)
					var stats Stats
					stressPeer(t, listener, &stats)
					stressPeer(t, dialer, nil)
					until := time.Now().Add(8 * time.Second)
					for stats.Links.Load() == 0 {
						if time.Now().After(until) {
							t.Fatal("no IPv6 carrier became ready")
						}
						time.Sleep(15 * time.Millisecond)
					}
					if peer := net.ParseIP(stats.GetPeerIP()); !peer.Equal(net.ParseIP(dialer.LocalIP)) {
						t.Fatalf("listener observed %s, want %s", peer, dialer.LocalIP)
					}
					for _, host := range []string{"127.0.0.1", "::1"} {
						if err := stressExchange(host, port, []byte("IPv6 carrier payload")); err != nil {
							t.Fatal(err)
						}
					}
				})
			}
		}
	}
}
