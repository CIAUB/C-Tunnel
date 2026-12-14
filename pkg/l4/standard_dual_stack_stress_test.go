//go:build stress && linux

package l4

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/hostip"

	"github.com/xtaci/kcp-go/v5"
)

// Exercise standard carriers through the same Run entry point on each underlay
// family. Both application endpoint families use each configured carrier.
func TestStressStandardDualStack(t *testing.T) {
	methods := []string{"tcp", "tcpmux", "udp", "udpmux", "ws", "wsmux", "wss", "wssmux", catalog.MethodQUICDatagram}
	for _, family := range []string{"ipv4", "ipv6"} {
		stressFamilyMatrix(t, family, methods, true)
	}
}

// The original IPv4 matrix already exercises TCP/PROXY at full load for
// these carriers. On IPv4 add UDP coverage; on IPv6 measure both workloads.
func TestStressAdditionalL4(t *testing.T) {
	var methods []string
	for _, method := range catalog.Methods {
		if method.SupportsNoInterface() || method.Name == "game-kcp" || method.Name == "pck" {
			methods = append(methods, method.Name)
		}
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		stressFamilyMatrix(t, family, methods, family == "ipv6")
	}
}

func stressFamilyMatrix(t *testing.T, family string, methods []string, loadTCP bool) {
	for _, method := range methods {
		if family == "ipv6" && method == "pck" {
			continue
		}
		for _, direct := range []bool{false, true} {
			for _, secure := range []bool{false, true} {
				if secure && !(catalog.TunnelConfig{Method: method}).SupportsStreamTLS() || !secure && method == catalog.MethodQUICDatagram {
					continue
				}
				stressFamilyCase(t, family, method, direct, secure, loadTCP)
			}
		}
	}
}

// Compare the same cold-start and peer-restart workloads in one process.
// Run with -count=5 to observe resource retention between consecutive waves.
func TestStressTargetedPaths(t *testing.T) {
	sessions := kcp.DefaultSnmp.Copy().CurrEstab
	// First use starts KCP's process-wide sender workers. Start them before
	// counting per-tunnel resources; each tested peer still starts cold.
	warmKCPSender(t)
	if got := kcp.DefaultSnmp.Copy().CurrEstab; got != sessions {
		t.Fatalf("KCP sender warmup retained sessions: %d -> %d", sessions, got)
	}
	runtime.GC()
	runtime.GC()
	before := stressSnapshot(t)
	stressFamilyCase(t, "ipv4", "udp", false, false, true)
	stressFamilyCase(t, "ipv6", "game-fec", true, false, true)
	stressFamilyCase(t, "ipv6", "game-dup", false, false, true)
	runtime.GC()
	runtime.GC()
	after := stressSnapshot(t)
	t.Logf("WAVE goroutines=%d/%d fd=%d/%d heap=%d/%d", before.goroutines, after.goroutines, before.fds, after.fds, before.heap, after.heap)
	live := kcp.DefaultSnmp.Copy().CurrEstab
	t.Logf("KCP_SESSIONS before=%d after=%d", sessions, live)
	if after.goroutines > before.goroutines || after.fds > before.fds || live != sessions {
		t.Error("resources still above baseline after peer cleanup")
	}
}

func warmKCPSender(t *testing.T) {
	t.Helper()
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	session, err := kcp.DialWithOptions(sink.LocalAddr().String(), nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := session.Write([]byte("warmup")); err != nil {
		t.Fatal(err)
	}
	if err := sink.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [1500]byte
	if _, _, err := sink.ReadFromUDP(packet[:]); err != nil {
		t.Fatal(err)
	}
}

func stressFamilyCase(t *testing.T, family, method string, direct, secure, loadTCP bool) {
	name := fmt.Sprintf("%s/%s/direct=%t/tls=%t", family, method, direct, secure)
	t.Run(name, func(t *testing.T) {
		stressTrackResources(t, method, name)
		listener, dialer, port := stressFixtureTo(t, method, direct, secure, family == "ipv6", stressWorkers, services(t))
		if os.Getenv("CT_L4_TRACE") == "1" {
			for _, cfg := range []*Config{&listener, &dialer} {
				role := cfg.Role
				cfg.Logf = func(format string, args ...any) {
					fmt.Fprintf(os.Stderr, "ENGINE %s %s %s\n", name, role, fmt.Sprintf(format, args...))
				}
			}
		}
		if family == "ipv4" {
			listener.LocalIP, listener.RemoteIP = "127.0.0.1", "127.0.0.2"
			dialer.LocalIP, dialer.RemoteIP = listener.RemoteIP, listener.LocalIP
			listener.Path, _ = hostip.ParsePath(listener.LocalIP, listener.RemoteIP)
			dialer.Path, _ = hostip.ParsePath(dialer.LocalIP, dialer.RemoteIP)
		}
		stressRestartEpochs(t, listener, dialer, name, port, func(t *testing.T, name string, forward, epoch int) {
			if loadTCP {
				stressLoadEpoch(t, name, forward, epoch)
			}
			stressDatagramEpoch(t, name, forward, epoch)
		})
	})
}

func stressDatagramEpoch(t *testing.T, name string, port, epoch int) {
	const workers, rounds, size = 8, 8, 768
	var ok atomic.Int64
	var wg sync.WaitGroup
	begin := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			host := "127.0.0.1"
			if w%2 == 1 {
				host = "::1"
			}
			c, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				t.Errorf("UDP dial: %v", err)
				return
			}
			defer c.Close()
			body := bytes.Repeat([]byte{byte(w + 1)}, size)
			received := make([]byte, size+1)
			for r := 0; r < rounds; r++ {
				binary.BigEndian.PutUint32(body, uint32(epoch*workers*rounds+w*rounds+r))
				if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				if _, err = c.Write(body); err != nil {
					t.Errorf("UDP write: %v", err)
					return
				}
				n, err := c.Read(received)
				if err != nil || !bytes.Equal(body, received[:n]) {
					t.Errorf("UDP echo from %s worker %d round %d: %d bytes, %v", host, w, r, n, err)
					return
				}
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	t.Logf("DATAGRAM %s epoch=%d flows=%d planned=%d verified=%d bytes=%d seconds=%.6f", name, epoch, workers, workers*rounds, ok.Load(), ok.Load()*size*2, time.Since(begin).Seconds())
}
