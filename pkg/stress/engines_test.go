//go:build stress

package stress

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/fleetupdate"
	"ctunnel/pkg/hostip"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/notify"
	"ctunnel/pkg/pathctl"
	"ctunnel/pkg/pck"
	"ctunnel/pkg/sponsor"
	"ctunnel/pkg/streamtls"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/webpanel"
)

const stressToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var stressIOBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 8<<10)
		return &b
	},
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatalf("free tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatalf("free udp port: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func freeBothPort(t *testing.T, exclude ...int) int {
	t.Helper()
	skip := func(p int) bool {
		for _, ex := range exclude {
			if p == ex {
				return true
			}
		}
		return false
	}
	for range 32 {
		ln, err := net.Listen("tcp4", ":0")
		if err != nil {
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, uerr := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		_ = ln.Close()
		if uerr != nil {
			continue
		}
		_ = pc.Close()
		if !skip(port) {
			return port
		}
	}
	t.Fatalf("failed to allocate free tcp+udp port")
	return 0
}

type tcpEchoBackend struct {
	ln     net.Listener
	port   int
	wg     sync.WaitGroup
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed atomic.Bool
}

func startTCPEchoBackend(t *testing.T) *tcpEchoBackend {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	b := &tcpEchoBackend{
		ln:    ln,
		port:  ln.Addr().(*net.TCPAddr).Port,
		conns: make(map[net.Conn]struct{}),
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if b.closed.Load() {
				_ = c.Close()
				continue
			}
			b.mu.Lock()
			b.conns[c] = struct{}{}
			b.mu.Unlock()
			b.wg.Add(1)
			go func(conn net.Conn) {
				defer b.wg.Done()
				defer func() {
					b.mu.Lock()
					delete(b.conns, conn)
					b.mu.Unlock()
					_ = conn.Close()
				}()
				bp := stressIOBufPool.Get().(*[]byte)
				defer stressIOBufPool.Put(bp)
				buf := *bp
				for {
					_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
					n, rerr := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(b.close)
	return b
}

func (b *tcpEchoBackend) close() {
	if !b.closed.CompareAndSwap(false, true) {
		return
	}
	_ = b.ln.Close()
	b.mu.Lock()
	for c := range b.conns {
		_ = c.Close()
	}
	b.mu.Unlock()
	_ = waitWGTimeout(&b.wg, 5*time.Second)
}

type udpEchoBackend struct {
	pc     *net.UDPConn
	port   int
	wg     sync.WaitGroup
	closed atomic.Bool
}

func startUDPEchoBackend(t *testing.T) *udpEchoBackend {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	b := &udpEchoBackend{
		pc:   pc,
		port: pc.LocalAddr().(*net.UDPAddr).Port,
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		buf := make([]byte, 8<<10)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	t.Cleanup(b.close)
	return b
}

func (b *udpEchoBackend) close() {
	if !b.closed.CompareAndSwap(false, true) {
		return
	}
	_ = b.pc.Close()
	_ = waitWGTimeout(&b.wg, 3*time.Second)
}

type queuedUDP struct {
	sendAt time.Time
	send   func([]byte)
	data   []byte
}

type udpDelayHeap []queuedUDP

func (h udpDelayHeap) Len() int           { return len(h) }
func (h udpDelayHeap) Less(i, j int) bool { return h[i].sendAt.Before(h[j].sendAt) }
func (h udpDelayHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *udpDelayHeap) Push(x any)        { *h = append(*h, x.(queuedUDP)) }
func (h *udpDelayHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// udpLossProxy sits in front of a UDP listener, dropping dropPct% of packets
// and adding up to maxJitter delay using per-client sockets and a single min-heap timer.
type udpLossProxy struct {
	front     *net.UDPConn
	port      int
	backend   *net.UDPAddr
	dropPct   int
	maxJitter time.Duration

	mu      sync.Mutex
	clients map[string]*net.UDPConn
	closed  bool

	txQ  chan queuedUDP
	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

func startUDPLossProxy(t *testing.T, backendPort, dropPct int, maxJitter time.Duration) *udpLossProxy {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udp proxy front: %v", err)
	}
	p := &udpLossProxy{
		front:     front,
		port:      front.LocalAddr().(*net.UDPAddr).Port,
		backend:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: backendPort},
		dropPct:   dropPct,
		maxJitter: maxJitter,
		clients:   make(map[string]*net.UDPConn),
		txQ:       make(chan queuedUDP, 1024),
		stop:      make(chan struct{}),
	}
	p.wg.Add(2)
	go p.pumpClients()
	go p.deliver()
	t.Cleanup(p.close)
	return p
}

func (p *udpLossProxy) backFor(cli *net.UDPAddr) *net.UDPConn {
	key := cli.String()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	if bc, ok := p.clients[key]; ok {
		return bc
	}
	if len(p.clients) >= 64 {
		return nil
	}
	bc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil
	}
	p.clients[key] = bc
	cliCopy := *cli
	p.wg.Add(1)
	go p.pumpBackend(bc, &cliCopy)
	return bc
}

func (p *udpLossProxy) enqueueOrSend(send func([]byte), data []byte) {
	if p.dropPct > 0 && rand.IntN(100) < p.dropPct {
		return
	}
	delay := time.Duration(0)
	if p.maxJitter > 0 {
		delay = time.Duration(rand.Int64N(int64(p.maxJitter)))
	}
	if delay == 0 {
		send(data)
		return
	}
	pkt := make([]byte, len(data))
	copy(pkt, data)
	select {
	case p.txQ <- queuedUDP{sendAt: time.Now().Add(delay), send: send, data: pkt}:
	default:
	}
}

func (p *udpLossProxy) pumpClients() {
	defer p.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, addr, err := p.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		bc := p.backFor(addr)
		if bc == nil {
			continue
		}
		p.enqueueOrSend(func(b []byte) { _, _ = bc.WriteToUDP(b, p.backend) }, buf[:n])
	}
}

func (p *udpLossProxy) pumpBackend(bc *net.UDPConn, cli *net.UDPAddr) {
	defer p.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, _, err := bc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		p.enqueueOrSend(func(b []byte) { _, _ = p.front.WriteToUDP(b, cli) }, buf[:n])
	}
}

func (p *udpLossProxy) deliver() {
	defer p.wg.Done()
	var h udpDelayHeap
	var tm *time.Timer
	var tmC <-chan time.Time
	defer func() {
		if tm != nil {
			tm.Stop()
		}
	}()
	resetTimer := func() {
		if len(h) == 0 {
			if tm != nil {
				tm.Stop()
			}
			tmC = nil
			return
		}
		wait := max(0, time.Until(h[0].sendAt))
		if tm == nil {
			tm = time.NewTimer(wait)
		} else {
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			tm.Reset(wait)
		}
		tmC = tm.C
	}
	for {
		select {
		case <-p.stop:
			return
		case q := <-p.txQ:
			heap.Push(&h, q)
			if len(h) == 1 || q.sendAt.Before(h[0].sendAt) {
				resetTimer()
			}
		case <-tmC:
			now := time.Now()
			for len(h) > 0 && !h[0].sendAt.After(now) {
				item := heap.Pop(&h).(queuedUDP)
				item.send(item.data)
			}
			resetTimer()
		}
	}
}

func (p *udpLossProxy) close() {
	p.once.Do(func() {
		close(p.stop)
		_ = p.front.Close()
		p.mu.Lock()
		p.closed = true
		for _, bc := range p.clients {
			_ = bc.Close()
		}
		p.mu.Unlock()
		_ = waitWGTimeout(&p.wg, 2*time.Second)
	})
}

func ensureStressIdentity(t *testing.T) (path, pin string) {
	t.Helper()
	path = streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(path)
	if err != nil {
		t.Fatalf("ensure streamtls identity: %v", err)
	}
	return path, pin
}

type l4EngineSpec struct {
	name          string
	mode          string // "reverse" or "direct"
	transport     string
	direct        bool
	streamTLS     bool
	profile       string
	pool, conns   int
	targetConns   int
	doUDP         bool
	lossyUDPProxy bool
	ppsOnly       bool
	padding       int
}

type tunnelPair struct {
	fwdPort    int
	udpFwdPort int
	iranStats  *l4.Stats
	stopProxy  func()
	stopAll    func()
	killPeer   func()
	startPeer  func() error
}

func startTunnelPair(t *testing.T, ctx context.Context, spec l4EngineSpec, tcpTarget, udpTarget int, identity, pin string) (*tunnelPair, error) {
	t.Helper()
	var tunPort, fwdPort, udpFwdPort int
	if spec.transport == "udp" || spec.transport == "udpmux" || spec.transport == "game-kcp" || spec.transport == catalog.MethodFakeTCP {
		tunPort = freeUDPPort(t)
	} else {
		tunPort = freeTCPPort(t)
	}
	fwdPort = freeBothPort(t, tunPort)

	dialPort := tunPort
	var lossProxy *udpLossProxy
	if spec.lossyUDPProxy && !spec.direct {
		lossProxy = startUDPLossProxy(t, tunPort, 5, 12*time.Millisecond)
		dialPort = lossProxy.port
	}

	forwards := []l4.Forward{{Listen: fwdPort, Target: tcpTarget}}
	if spec.doUDP && udpTarget > 0 {
		udpFwdPort = freeBothPort(t, tunPort, fwdPort)
		forwards = append(forwards, l4.Forward{Listen: udpFwdPort, Target: udpTarget})
	}

	var logCount atomic.Int32
	logf := func(format string, args ...any) {
		if logCount.Add(1) <= 8 {
			t.Logf("[l4 %s/%s] "+format, append([]any{spec.name, spec.mode}, args...)...)
		}
	}
	iranCfg := l4.Config{
		Role:      "iran",
		Transport: spec.transport,
		Direct:    spec.direct,
		Port:      tunPort,
		Token:     stressToken,
		Forwards:  forwards,
		Profile:   spec.profile,
		Pool:      spec.pool,
		Conns:     spec.conns,
		StreamTLS: spec.streamTLS,
		Padding:   spec.padding,
		Logf:      logf,
	}
	kharejCfg := l4.Config{
		Role:      "kharej",
		Transport: spec.transport,
		Direct:    spec.direct,
		Port:      dialPort,
		RemoteIP:  "127.0.0.1",
		Token:     stressToken,
		Profile:   spec.profile,
		Pool:      spec.pool,
		Conns:     spec.conns,
		StreamTLS: spec.streamTLS,
		Padding:   spec.padding,
		Logf:      logf,
	}
	if spec.direct {
		iranCfg.Port = dialPort
		iranCfg.RemoteIP = "127.0.0.1"
		kharejCfg.Port = tunPort
		kharejCfg.RemoteIP = ""
	}
	if spec.transport == "pck" {
		// Give the two raw packet sockets distinct loopback source addresses so
		// StrictPath resolves lo via policy routing on both ends.
		if spec.direct {
			kharejCfg.LocalIP, kharejCfg.RemoteIP = "127.0.0.1", "127.0.0.2"
			iranCfg.LocalIP, iranCfg.RemoteIP = "127.0.0.2", "127.0.0.1"
		} else {
			iranCfg.LocalIP, iranCfg.RemoteIP = "127.0.0.1", "127.0.0.2"
			kharejCfg.LocalIP, kharejCfg.RemoteIP = "127.0.0.2", "127.0.0.1"
		}
		iranCfg.Path, _ = hostip.ParsePath(iranCfg.LocalIP, iranCfg.RemoteIP)
		kharejCfg.Path, _ = hostip.ParsePath(kharejCfg.LocalIP, kharejCfg.RemoteIP)
	}
	if spec.streamTLS {
		if spec.direct {
			kharejCfg.StreamIdentityPath = identity
			iranCfg.StreamPin = pin
		} else {
			iranCfg.StreamIdentityPath = identity
			kharejCfg.StreamPin = pin
		}
	}

	rootCtx, rootCancel := context.WithCancel(ctx)
	iranStats := &l4.Stats{}
	var rootWG sync.WaitGroup
	var peerMu sync.Mutex
	var peerCancel context.CancelFunc
	var peerWG sync.WaitGroup
	var firstErr error
	var errMu sync.Mutex
	setErr := func(err error) {
		if err == nil || errors.Is(err, context.Canceled) {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	startEnd := func(wg *sync.WaitGroup, cctx context.Context, cfg l4.Config, st *l4.Stats) (chan struct{}, chan error) {
		ready := make(chan struct{})
		done := make(chan error, 1)
		var once sync.Once
		cfg.OnReady = func() { once.Do(func() { close(ready) }) }
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := l4.Run(cctx, cfg, st)
			setErr(err)
			done <- err
		}()
		return ready, done
	}

	waitReady := func(ready chan struct{}, done chan error, role string) error {
		select {
		case <-ready:
			return nil
		case err := <-done:
			return fmt.Errorf("%s exited before ready: %w", role, err)
		case <-time.After(10 * time.Second):
			return fmt.Errorf("%s ready timeout", role)
		}
	}

	startKharej := func() error {
		peerMu.Lock()
		defer peerMu.Unlock()
		if peerCancel != nil {
			peerCancel()
			_ = waitWGTimeout(&peerWG, 5*time.Second)
		}
		pctx, pcancel := context.WithCancel(rootCtx)
		peerCancel = pcancel
		ready, done := startEnd(&peerWG, pctx, kharejCfg, nil)
		if spec.direct {
			if err := waitReady(ready, done, "kharej"); err != nil {
				return err
			}
		}
		return nil
	}

	if spec.direct {
		if err := startKharej(); err != nil {
			rootCancel()
			return nil, err
		}
		ready, done := startEnd(&rootWG, rootCtx, iranCfg, iranStats)
		if err := waitReady(ready, done, "iran"); err != nil {
			rootCancel()
			_ = waitWGTimeout(&peerWG, 5*time.Second)
			_ = waitWGTimeout(&rootWG, 5*time.Second)
			return nil, err
		}
	} else {
		ready, done := startEnd(&rootWG, rootCtx, iranCfg, iranStats)
		if err := waitReady(ready, done, "iran"); err != nil {
			rootCancel()
			_ = waitWGTimeout(&rootWG, 5*time.Second)
			return nil, err
		}
		if err := startKharej(); err != nil {
			rootCancel()
			_ = waitWGTimeout(&rootWG, 5*time.Second)
			return nil, err
		}
	}

	waitLinks := func(timeout time.Duration) bool {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if iranStats.Links.Load() > 0 {
				return true
			}
			time.Sleep(15 * time.Millisecond)
		}
		return false
	}
	if !waitLinks(10 * time.Second) {
		rootCancel()
		peerMu.Lock()
		if peerCancel != nil {
			peerCancel()
		}
		peerMu.Unlock()
		_ = waitWGTimeout(&peerWG, 5*time.Second)
		_ = waitWGTimeout(&rootWG, 5*time.Second)
		errMu.Lock()
		err := firstErr
		errMu.Unlock()
		return nil, fmt.Errorf("links never established (%v)", err)
	}

	var stopProxy func()
	if lossProxy != nil {
		stopProxy = lossProxy.close
	}
	var stopOnce sync.Once
	tp := &tunnelPair{
		fwdPort:    fwdPort,
		udpFwdPort: udpFwdPort,
		iranStats:  iranStats,
		stopProxy:  stopProxy,
		killPeer: func() {
			peerMu.Lock()
			c := peerCancel
			peerCancel = nil
			peerMu.Unlock()
			if c != nil {
				c()
				_ = waitWGTimeout(&peerWG, 5*time.Second)
			}
		},
		startPeer: func() error {
			if err := startKharej(); err != nil {
				return err
			}
			if !waitLinks(8 * time.Second) {
				return errors.New("links did not recover after restart")
			}
			return nil
		},
		stopAll: func() {
			stopOnce.Do(func() {
				if stopProxy != nil {
					stopProxy()
				}
				rootCancel()
				peerMu.Lock()
				if peerCancel != nil {
					peerCancel()
					peerCancel = nil
				}
				peerMu.Unlock()
				okPeer := waitWGTimeout(&peerWG, 10*time.Second)
				okRoot := waitWGTimeout(&rootWG, 10*time.Second)
				if !okPeer || !okRoot {
					t.Logf("VERDICT: FAIL [P0: engine-shutdown-timeout] %s/%s peer=%v root=%v", spec.name, spec.mode, okPeer, okRoot)
				}
			})
		},
	}
	return tp, nil
}

func runTCPChaosPhases(
	t *testing.T,
	fwdPort, udpFwdPort int,
	targetConns int,
	doUDP bool,
	ppsOnly bool,
	prof *profileSession,
	killPeer func(),
	startPeer func() error,
	iranStats *l4.Stats,
) (peakConns int64, throughputMiBS, pps float64, extraFailures []string) {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdPort))
	var peak atomic.Int64
	var active atomic.Int64

	// Phase 1: Concurrency Flood.
	phase1Done := make(chan struct{})
	var phase1WG sync.WaitGroup
	dialSem := make(chan struct{}, min(64, targetConns))
	var dialed, connected atomic.Int64
	var firstPhase1Err atomic.Value
	recordP1Err := func(err error) {
		if err != nil {
			firstPhase1Err.CompareAndSwap(nil, err.Error())
		}
	}

	for i := range targetConns {
		dialSem <- struct{}{}
		phase1WG.Add(1)
		go func(idx int) {
			defer phase1WG.Done()
			release := sync.OnceFunc(func() { <-dialSem })
			defer release()
			c, err := localDialer(idx, 5*time.Second).Dial("tcp4", addr)
			if err != nil {
				recordP1Err(err)
				dialed.Add(1)
				return
			}
			defer c.Close()
			var ping [32]byte
			ping[0] = byte(idx)
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(ping[:]); err != nil {
				recordP1Err(err)
				dialed.Add(1)
				return
			}
			if _, err := io.ReadFull(c, ping[:]); err != nil {
				recordP1Err(err)
				dialed.Add(1)
				return
			}
			_ = c.SetDeadline(time.Time{})
			cur := active.Add(1)
			connected.Add(1)
			updateMax(&peak, cur)
			dialed.Add(1)
			release()
			defer active.Add(-1)
			<-phase1Done
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write(ping[:16])
			_, _ = io.ReadFull(c, ping[:16])
		}(i)
	}
	// Wait for ramp dialers to finish, hold peak briefly, and capture peak heap profile.
	waitDeadline := time.Now().Add(min(15*time.Second, max(3*time.Second, *flagSoak*3)))
	for int(dialed.Load()) < targetConns && time.Now().Before(waitDeadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := connected.Load(); got < int64(targetConns) {
		t.Logf("phase1 connected %d/%d (firstErr=%v)", got, targetConns, firstPhase1Err.Load())
	}
	time.Sleep(min(1*time.Second, max(200*time.Millisecond, *flagSoak/3)))
	prof.writeHeapPeak(t)
	close(phase1Done)
	_ = waitWGTimeout(&phase1WG, 15*time.Second)

	// Phase 2: Sustained bidirectional throughput soak + high-PPS small packets.
	soakDur := *flagSoak
	soakCtx, soakCancel := context.WithTimeout(context.Background(), soakDur)
	var bytesTx, bytesRx, ppsCount atomic.Int64
	var soakWG sync.WaitGroup
	soakStart := time.Now()

	bulkWorkers := min(32, max(4, targetConns/16))
	ppsWorkers := min(16, max(2, targetConns/32))
	if ppsOnly {
		bulkWorkers = min(4, max(1, targetConns/16))
		ppsWorkers = min(64, max(4, targetConns/8))
	}

	for i := range bulkWorkers {
		soakWG.Add(1)
		go func(idx int) {
			defer soakWG.Done()
			for soakCtx.Err() == nil {
				c, err := localDialer(idx, 3*time.Second).DialContext(soakCtx, "tcp4", addr)
				if err != nil {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				cur := active.Add(1)
				updateMax(&peak, cur)
				doneRead := make(chan struct{})
				go func(conn net.Conn) {
					defer close(doneRead)
					bp := stressIOBufPool.Get().(*[]byte)
					defer stressIOBufPool.Put(bp)
					buf := *bp
					for soakCtx.Err() == nil {
						_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
						n, err := conn.Read(buf)
						if n > 0 {
							bytesRx.Add(int64(n))
						}
						if err != nil {
							return
						}
					}
				}(c)
				bp := stressIOBufPool.Get().(*[]byte)
				buf := *bp
				for i := range buf {
					buf[i] = byte(idx + i)
				}
				for soakCtx.Err() == nil {
					_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
					n, err := c.Write(buf)
					if n > 0 {
						bytesTx.Add(int64(n))
					}
					if err != nil {
						break
					}
				}
				stressIOBufPool.Put(bp)
				_ = c.Close()
				<-doneRead
				active.Add(-1)
			}
		}(i)
	}

	for i := range ppsWorkers {
		soakWG.Add(1)
		go func(idx int) {
			defer soakWG.Done()
			var pkt [256]byte
			var reply [256]byte
			seq := idx
			for soakCtx.Err() == nil {
				c, err := localDialer(idx+32, 3*time.Second).DialContext(soakCtx, "tcp4", addr)
				if err != nil {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				for soakCtx.Err() == nil {
					sz := 64 + (seq % 193)
					seq++
					pkt[0] = byte(seq)
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					if _, err := c.Write(pkt[:sz]); err != nil {
						break
					}
					bytesTx.Add(int64(sz))
					if _, err := io.ReadFull(c, reply[:sz]); err != nil {
						break
					}
					bytesRx.Add(int64(sz))
					ppsCount.Add(1)
				}
				_ = c.Close()
			}
		}(i)
	}

	if doUDP && udpFwdPort > 0 {
		udpWorkers := min(16, max(2, targetConns/32))
		if ppsOnly {
			udpWorkers = min(32, max(4, targetConns/16))
		}
		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpFwdPort}
		for i := range udpWorkers {
			soakWG.Add(1)
			go func(idx int) {
				defer soakWG.Done()
				uc, err := net.DialUDP("udp4", localUDPAddr(idx), dst)
				if err != nil {
					return
				}
				defer uc.Close()
				var pkt [256]byte
				var reply [512]byte
				seq := idx
				for soakCtx.Err() == nil {
					sz := 64 + (seq % 193)
					seq++
					pkt[0] = byte(seq)
					_ = uc.SetDeadline(time.Now().Add(1 * time.Second))
					if _, err := uc.Write(pkt[:sz]); err != nil {
						continue
					}
					bytesTx.Add(int64(sz))
					n, err := uc.Read(reply[:])
					if err != nil {
						continue
					}
					bytesRx.Add(int64(n))
					ppsCount.Add(1)
				}
			}(i)
		}
	}

	soakWG.Wait()
	soakCancel()
	soakElapsed := time.Since(soakStart)
	if soakElapsed > 0 {
		throughputMiBS = float64(bytesTx.Load()+bytesRx.Load()) / mib / soakElapsed.Seconds()
		pps = float64(ppsCount.Load()) / soakElapsed.Seconds()
	}

	// Phase 3: Hostile Chaos.
	chaosDur := *flagChaos
	chaosCtx, chaosCancel := context.WithTimeout(context.Background(), chaosDur)
	var chaosWG sync.WaitGroup

	// (a) Slow readers stalling up to 10s while sender blasts data.
	slowCount := min(32, max(2, targetConns/32))
	stallDur := min(10*time.Second, max(300*time.Millisecond, chaosDur*3/4))
	writeBound := min(12*time.Second, chaosDur)
	for i := range slowCount {
		chaosWG.Add(1)
		go func(idx int) {
			defer chaosWG.Done()
			c, err := localDialer(idx, 3*time.Second).DialContext(chaosCtx, "tcp4", addr)
			if err != nil {
				return
			}
			defer c.Close()
			doneSend := make(chan struct{})
			go func() {
				defer close(doneSend)
				bp := stressIOBufPool.Get().(*[]byte)
				defer stressIOBufPool.Put(bp)
				buf := *bp
				deadline := time.Now().Add(writeBound)
				for chaosCtx.Err() == nil && time.Now().Before(deadline) {
					_ = c.SetWriteDeadline(time.Now().Add(min(1*time.Second, time.Until(deadline))))
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
			tm := time.NewTimer(stallDur)
			select {
			case <-chaosCtx.Done():
				tm.Stop()
			case <-tm.C:
			}
			_ = c.Close()
			<-doneSend
		}(i)
	}

	// (b) Half-close CloseWrite zombie flood.
	zombieCount := min(256, max(4, targetConns/8))
	zombieSem := make(chan struct{}, min(64, zombieCount))
	for i := range zombieCount {
		chaosWG.Add(1)
		go func(idx int) {
			defer chaosWG.Done()
			select {
			case zombieSem <- struct{}{}:
			case <-chaosCtx.Done():
				return
			}
			defer func() { <-zombieSem }()
			c, err := localDialer(idx+64, 2*time.Second).DialContext(chaosCtx, "tcp4", addr)
			if err != nil {
				return
			}
			defer c.Close()
			var payload [1024]byte
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write(payload[:])
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			wait := min(4*time.Second, max(200*time.Millisecond, chaosDur/2))
			tm := time.NewTimer(wait)
			select {
			case <-chaosCtx.Done():
				tm.Stop()
			case <-tm.C:
			}
		}(i)
	}

	// (c) Abrupt SetLinger(0) RST flood.
	rstCount := min(256, max(4, targetConns/8))
	rstSem := make(chan struct{}, min(64, rstCount))
	for i := range rstCount {
		chaosWG.Add(1)
		go func(idx int) {
			defer chaosWG.Done()
			select {
			case rstSem <- struct{}{}:
			case <-chaosCtx.Done():
				return
			}
			defer func() { <-rstSem }()
			c, err := localDialer(idx+128, 2*time.Second).DialContext(chaosCtx, "tcp4", addr)
			if err != nil {
				return
			}
			var payload [512]byte
			_ = c.SetWriteDeadline(time.Now().Add(1 * time.Second))
			_, _ = c.Write(payload[:])
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}(i)
	}

	// (d) Rapid conn/s churn.
	churnWorkers := min(32, max(4, targetConns/16))
	for i := range churnWorkers {
		chaosWG.Add(1)
		go func(idx int) {
			defer chaosWG.Done()
			var msg [64]byte
			var resp [64]byte
			for chaosCtx.Err() == nil {
				c, err := localDialer(idx+192, 1500*time.Millisecond).DialContext(chaosCtx, "tcp4", addr)
				if err != nil {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
				if _, err := c.Write(msg[:]); err == nil {
					_, _ = io.ReadFull(c, resp[:])
				}
				_ = c.Close()
			}
		}(i)
	}

	// (e) Carrier blackhole kill & reconnect mid-chaos.
	if killPeer != nil && startPeer != nil {
		chaosWG.Add(1)
		go func() {
			defer chaosWG.Done()
			waitStart := min(2*time.Second, max(200*time.Millisecond, chaosDur/3))
			tm := time.NewTimer(waitStart)
			select {
			case <-chaosCtx.Done():
				tm.Stop()
				return
			case <-tm.C:
			}
			killPeer()
			blackhole := min(3*time.Second, max(300*time.Millisecond, chaosDur/3))
			tm2 := time.NewTimer(blackhole)
			select {
			case <-chaosCtx.Done():
				tm2.Stop()
			case <-tm2.C:
			}
			if err := startPeer(); err != nil {
				extraFailures = append(extraFailures, "reconnect-failed")
				t.Logf("carrier reconnect failed: %v", err)
			} else if iranStats != nil && iranStats.Links.Load() == 0 {
				extraFailures = append(extraFailures, "reconnect-no-links")
			}
		}()
	}

	chaosWG.Wait()
	chaosCancel()

	// Sanity check one post-chaos echo round-trip when traffic resumes before Phase 4 idle.
	if c, err := localDialer(0, 3*time.Second).Dial("tcp4", addr); err == nil {
		var buf [32]byte
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write(buf[:])
		_, _ = io.ReadFull(c, buf[:])
		_ = c.Close()
	}

	return peak.Load(), throughputMiBS, pps, extraFailures
}

func runL4Stress(t *testing.T, spec l4EngineSpec) {
	t.Helper()
	target := scaledCount(spec.targetConns, 4)
	tcpBack := startTCPEchoBackend(t)
	udpTarget := 0
	if spec.doUDP {
		udpTarget = startUDPEchoBackend(t).port
	}
	var identity, pin string
	if spec.streamTLS {
		identity, pin = ensureStressIdentity(t)
	}

	baseSnap := settledSnapshot()
	label := spec.name + "-" + spec.mode
	var pair *tunnelPair
	var err error
	for range 3 {
		pair, err = startTunnelPair(t, context.Background(), spec, tcpBack.port, udpTarget, identity, pin)
		if err == nil || !strings.Contains(err.Error(), "address already in use") {
			break
		}
	}
	if err != nil {
		t.Fatalf("%s setup failed: %v", label, err)
	}

	prof := startProfiles(t, label)
	pt := startPeakTracker()
	activeStart := snapshotRuntime()

	peakConns, throughputMiBS, pps, extraFailures := runTCPChaosPhases(
		t, pair.fwdPort, pair.udpFwdPort, target, spec.doUDP, spec.ppsOnly, prof, pair.killPeer, pair.startPeer, pair.iranStats,
	)

	activeEnd := snapshotRuntime()
	prof.stopCPU()
	peakHeap, peakRSS := pt.finish()

	// Close any auxiliary loss proxy before Phase 4 drain so its sockets and
	// goroutines are not attributed to the engine under test.
	if pair.stopProxy != nil {
		pair.stopProxy()
	}

	// Phase 4: Dual measurement — idle CPU while engine is still running, then full drain + teardown.
	idleWin := min(5*time.Second, *flagDrain)
	idleCPU, idleSnap := measureIdleCPU(idleWin)
	if rem := *flagDrain - idleWin; rem > 0 {
		time.Sleep(rem)
	}
	pair.stopAll()
	postSnap := settledSnapshot()
	prof.writePost(t)

	evaluateAndReport(
		t, spec.name, spec.mode, target, peakConns, throughputMiBS, pps,
		activeStart, activeEnd, peakHeap, peakRSS, idleCPU, idleSnap, baseSnap, postSnap, extraFailures,
	)
}

func verifyReverseOnly(t *testing.T, transport string) {
	t.Helper()
	_, pin := ensureStressIdentity(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := l4.Run(ctx, l4.Config{
		Role:      "iran",
		Transport: transport,
		Direct:    true,
		Port:      freeTCPPort(t),
		RemoteIP:  "127.0.0.1",
		Token:     stressToken,
		StreamTLS: true,
		StreamPin: pin,
	}, nil)
	if err == nil {
		t.Errorf("%s unexpectedly accepted Direct mode", transport)
	} else {
		t.Logf("%s direct mode rejected as expected: %v", transport, err)
	}
}

func TestStressTCP(t *testing.T) {
	for _, mode := range []struct {
		name   string
		direct bool
	}{
		{"reverse", false},
		{"direct", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			runL4Stress(t, l4EngineSpec{
				name:        "tcp",
				mode:        mode.name,
				transport:   "tcp",
				direct:      mode.direct,
				profile:     catalog.ProfileTurbo,
				targetConns: 5000,
			})
		})
	}
}

func TestStressStreamTLS(t *testing.T) {
	for _, mode := range []struct {
		name   string
		direct bool
	}{
		{"reverse", false},
		{"direct", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			runL4Stress(t, l4EngineSpec{
				name:        "stream-tls",
				mode:        mode.name,
				transport:   "tcp",
				direct:      mode.direct,
				streamTLS:   true,
				profile:     catalog.ProfileTurbo,
				targetConns: 5000,
			})
		})
	}
}

func TestStressTCPMux(t *testing.T) {
	for _, mode := range []struct {
		name   string
		direct bool
	}{
		{"reverse", false},
		{"direct", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			runL4Stress(t, l4EngineSpec{
				name:        "tcpmux",
				mode:        mode.name,
				transport:   "tcpmux",
				direct:      mode.direct,
				profile:     catalog.ProfileTurbo,
				targetConns: 3000,
			})
		})
	}
}

func TestStressAtlas(t *testing.T) {
	verifyReverseOnly(t, catalog.MethodAtlas)
	runL4Stress(t, l4EngineSpec{
		name:        "atlas",
		mode:        "reverse",
		transport:   catalog.MethodAtlas,
		streamTLS:   true,
		profile:     catalog.ProfileTurbo,
		targetConns: 2000,
		doUDP:       true,
	})
}

func TestStressHelios(t *testing.T) {
	verifyReverseOnly(t, catalog.MethodHelios)
	runL4Stress(t, l4EngineSpec{
		name:        "helios",
		mode:        "reverse",
		transport:   catalog.MethodHelios,
		streamTLS:   true,
		profile:     catalog.ProfileTurbo,
		targetConns: 2000,
		doUDP:       true,
	})
}

func TestStressFakeTCP(t *testing.T) {
	for _, mode := range []struct {
		name   string
		direct bool
	}{
		{"reverse", false},
		{"direct", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			runL4Stress(t, l4EngineSpec{
				name:        "faketcp",
				mode:        mode.name,
				transport:   catalog.MethodFakeTCP,
				direct:      mode.direct,
				profile:     catalog.ProfileTurbo,
				targetConns: 2000,
				doUDP:       true,
				padding:     16,
			})
		})
	}
}

func TestStressWSMux(t *testing.T) {
	for _, mode := range []struct {
		name   string
		direct bool
	}{
		{"reverse", false},
		{"direct", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			runL4Stress(t, l4EngineSpec{
				name:        "wsmux",
				mode:        mode.name,
				transport:   "wsmux",
				direct:      mode.direct,
				profile:     catalog.ProfileTurbo,
				targetConns: 3000,
			})
		})
	}
}

func TestStressGameKCP(t *testing.T) {
	t.Run("game-kcp", func(t *testing.T) {
		runL4Stress(t, l4EngineSpec{
			name:          "game-kcp",
			mode:          "reverse",
			transport:     "game-kcp",
			profile:       catalog.ProfileTurbo,
			targetConns:   1000,
			doUDP:         true,
			lossyUDPProxy: true,
			ppsOnly:       true,
		})
	})

	t.Run("pck", func(t *testing.T) {
		probePort := uint16(freeTCPPort(t))
		pc, err := pck.ListenWithOptions(probePort, stressToken, pck.Options{DisableRSTGuard: true})
		if err != nil {
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || strings.Contains(err.Error(), "not permitted") {
				t.Skipf("pck raw socket unavailable without CAP_NET_RAW: %v", err)
			}
			t.Skipf("pck carrier unavailable in this environment: %v", err)
		}
		_ = pc.Close()
		runL4Stress(t, l4EngineSpec{
			name:        "pck",
			mode:        "reverse",
			transport:   "pck",
			profile:     catalog.ProfileTurbo,
			targetConns: 1000,
			ppsOnly:     true,
		})
	})
}

type stressPathSession struct {
	srtt       atomic.Int32
	snd, rcv   atomic.Int64
	ackNoDelay atomic.Bool
	writeDelay atomic.Bool
}

func (s *stressPathSession) GetSRTT() int32 { return s.srtt.Load() }
func (s *stressPathSession) SetWindowSize(snd, rcv int) {
	s.snd.Store(int64(snd))
	s.rcv.Store(int64(rcv))
}
func (s *stressPathSession) SetACKNoDelay(v bool) { s.ackNoDelay.Store(v) }
func (s *stressPathSession) SetWriteDelay(v bool) { s.writeDelay.Store(v) }

func TestStressUDPPathctl(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		runL4Stress(t, l4EngineSpec{
			name:        "udp",
			mode:        "reverse",
			transport:   "udp",
			profile:     catalog.ProfileTurbo,
			targetConns: 1000,
			doUDP:       true,
			ppsOnly:     true,
		})
	})
	t.Run("udpmux", func(t *testing.T) {
		runL4Stress(t, l4EngineSpec{
			name:        "udpmux",
			mode:        "reverse",
			transport:   "udpmux",
			profile:     catalog.ProfileTurbo,
			targetConns: 1000,
			doUDP:       true,
			ppsOnly:     true,
		})
	})
	t.Run("pathctl-failover", func(t *testing.T) {
		baseSnap := settledSnapshot()
		prof := startProfiles(t, "pathctl-failover")
		pt := startPeakTracker()
		activeStart := snapshotRuntime()

		const laneCount = 8
		lanes := make([]*stressPathSession, laneCount)
		for i := range lanes {
			ls := &stressPathSession{}
			ls.srtt.Store(int32(15 + i*5))
			lanes[i] = ls
		}
		var mu sync.Mutex
		activeIdx := 0
		var txDrops, txSent, rxBytes atomic.Uint64
		var isActive atomic.Bool
		isActive.Store(true)
		var switches atomic.Int64

		ctrl := pathctl.New(pathctl.Config{
			Ceiling:      4096,
			Rcv:          4096,
			Tick:         10 * time.Millisecond,
			WantBatching: true,
			ReceivedBytes: func() uint64 {
				return rxBytes.Load()
			},
			Active: func() bool {
				return isActive.Load()
			},
			Sessions: func() ([]pathctl.Session, uint64, uint64) {
				mu.Lock()
				a := lanes[activeIdx%laneCount]
				b := lanes[(activeIdx+1)%laneCount]
				mu.Unlock()
				return []pathctl.Session{a, b}, txDrops.Load(), txSent.Load()
			},
		})

		done := make(chan struct{})
		var ctrlWG sync.WaitGroup
		ctrlWG.Add(1)
		go func() {
			defer ctrlWG.Done()
			ctrl.Run(done)
		}()

		dur := max(2*time.Second, *flagSoak+*flagChaos)
		end := time.Now().Add(dur)
		step := 0
		for time.Now().Before(end) {
			step++
			if step%10 == 0 {
				mu.Lock()
				activeIdx = (activeIdx + 1) % laneCount
				mu.Unlock()
				switches.Add(1)
			}
			for i, ls := range lanes {
				if (step+i)%7 == 0 {
					ls.srtt.Store(int32(120 + (step % 150)))
				} else {
					ls.srtt.Store(int32(12 + (i+step)%25))
				}
			}
			txSent.Add(500)
			if step%5 == 0 {
				txDrops.Add(20)
			}
			rxBytes.Add(40_000)
			isActive.Store(step%20 != 0)
			time.Sleep(15 * time.Millisecond)
		}

		activeEnd := snapshotRuntime()
		prof.stopCPU()
		peakHeap, peakRSS := pt.finish()

		isActive.Store(false)
		idleWin := min(5*time.Second, *flagDrain)
		idleCPU, idleSnap := measureIdleCPU(idleWin)
		if rem := *flagDrain - idleWin; rem > 0 {
			time.Sleep(rem)
		}
		close(done)
		_ = waitWGTimeout(&ctrlWG, 5*time.Second)
		postSnap := settledSnapshot()
		prof.writePost(t)

		pps := float64(switches.Load()) / max(dur.Seconds(), 0.001)
		evaluateAndReport(
			t, "pathctl", "failover", laneCount, int64(laneCount), 0, pps,
			activeStart, activeEnd, peakHeap, peakRSS, idleCPU, idleSnap, baseSnap, postSnap, nil,
		)
	})
}

func TestStressControlPlane(t *testing.T) {
	origRun := tunnel.Run
	origTraffic, origLock := tunnel.TrafficDir, tunnel.LockDir
	origAPIBase := notify.APIBase
	origCfg, origState, origStatus := notify.ConfigPath, notify.StatePath, notify.StatusPath
	origManifest, origAssets, origSponsorClient := sponsor.ManifestURL, sponsor.AssetsAPIURL, sponsor.HTTPClient

	storeDir := t.TempDir()
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return "active", nil
		}
		return "active", nil
	}
	tunnel.TrafficDir = filepath.Join(storeDir, "traffic")
	tunnel.LockDir = storeDir
	notify.ConfigPath = filepath.Join(storeDir, "telegram.json")
	notify.StatePath = filepath.Join(storeDir, "telegram-state.json")
	notify.StatusPath = filepath.Join(storeDir, "telegram-status.json")
	sponsor.ManifestURL = ""
	sponsor.AssetsAPIURL = ""
	sponsor.HTTPClient = nil

	t.Cleanup(func() {
		tunnel.Run = origRun
		tunnel.TrafficDir, tunnel.LockDir = origTraffic, origLock
		notify.APIBase = origAPIBase
		notify.ConfigPath, notify.StatePath, notify.StatusPath = origCfg, origState, origStatus
		sponsor.ManifestURL, sponsor.AssetsAPIURL, sponsor.HTTPClient = origManifest, origAssets, origSponsorClient
	})

	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		t.Fatalf("load store: %v", err)
	}
	if err := st.Upsert(catalog.TunnelConfig{
		Name: "cp-tcp", Role: "iran", Method: "tcp", Port: freeTCPPort(t), Token: stressToken,
	}); err != nil {
		t.Fatalf("upsert cp-tcp: %v", err)
	}
	if err := st.Upsert(catalog.TunnelConfig{
		Name: "cp-tls", Role: "iran", Method: "tcp", Port: freeTCPPort(t), Token: stressToken, StreamTLS: true,
	}); err != nil {
		t.Fatalf("upsert cp-tls: %v", err)
	}

	var tgReqs atomic.Int64
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := tgReqs.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			tm := time.NewTimer(250 * time.Millisecond)
			select {
			case <-r.Context().Done():
				tm.Stop()
				return
			case <-tm.C:
			}
			fmt.Fprintf(w, `{"ok":true,"result":[{"update_id":%d}]}`, n)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	t.Cleanup(tgSrv.Close)
	notify.APIBase = tgSrv.URL

	nCfg := notify.DefaultConfig()
	nCfg.Token = "000000:" + strings.Repeat("A", 35)
	nCfg.ChatID = "100001"
	nCfg.Down = false
	nCfg.Daily = false
	nCfg.PremiumEmoji = "off"
	if err := notify.SaveConfig(nCfg); err != nil {
		t.Fatalf("save notify config: %v", err)
	}

	tcpBack := startTCPEchoBackend(t)
	identity, pin := ensureStressIdentity(t)
	baseSnap := settledSnapshot()

	panelPort := freeTCPPort(t)
	panelAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(panelPort))
	wpSrv := webpanel.NewServer(storeDir, panelAddr)
	panelCfg, err := webpanel.LoadConfig(storeDir)
	if err != nil {
		t.Fatalf("load panel config: %v", err)
	}
	wpBase := "http://" + panelAddr + panelCfg.BasePath

	agentLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen agent: %v", err)
	}
	agentSrv := fleetupdate.NewAgentServer(storeDir)
	notifier := notify.New(
		storeDir,
		func(catalog.TunnelConfig) bool { return true },
		func(catalog.TunnelConfig) bool { return true },
	)

	cpCtx, cpCancel := context.WithCancel(context.Background())
	var cpWG sync.WaitGroup
	cpWG.Add(3)
	go func() {
		defer cpWG.Done()
		_ = wpSrv.Serve(cpCtx)
	}()
	go func() {
		defer cpWG.Done()
		agentSrv.ServeListener(cpCtx, agentLn)
	}()
	go func() {
		defer cpWG.Done()
		notifier.Run(cpCtx)
	}()

	// Wait until panel listener is ready and authenticate.
	hc := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer hc.CloseIdleConnections()

	var authCookie *http.Cookie
	loginBody := fmt.Sprintf(`{"code":%q}`, st.PanelCode)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, err := hc.Post(wpBase+"/api/login", "application/json", strings.NewReader(loginBody))
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK && len(res.Cookies()) > 0 {
				authCookie = res.Cookies()[0]
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if authCookie == nil {
		cpCancel()
		_ = agentLn.Close()
		_ = waitWGTimeout(&cpWG, 5*time.Second)
		t.Fatal("webpanel login failed")
	}

	// Start active TCP + StreamTLS tunnel traffic alongside control plane.
	plainPair, err := startTunnelPair(t, context.Background(), l4EngineSpec{
		name: "cp-tcp", mode: "reverse", transport: "tcp", profile: catalog.ProfileTurbo,
	}, tcpBack.port, 0, "", "")
	if err != nil {
		cpCancel()
		_ = agentLn.Close()
		_ = waitWGTimeout(&cpWG, 5*time.Second)
		t.Fatalf("start cp-tcp pair: %v", err)
	}
	tlsPair, err := startTunnelPair(t, context.Background(), l4EngineSpec{
		name: "cp-tls", mode: "reverse", transport: "tcp", streamTLS: true, profile: catalog.ProfileTurbo,
	}, tcpBack.port, 0, identity, pin)
	if err != nil {
		plainPair.stopAll()
		cpCancel()
		_ = agentLn.Close()
		_ = waitWGTimeout(&cpWG, 5*time.Second)
		t.Fatalf("start cp-tls pair: %v", err)
	}

	prof := startProfiles(t, "control-plane")
	pt := startPeakTracker()
	activeStart := snapshotRuntime()

	trafficDur := max(2*time.Second, *flagSoak+*flagChaos)
	loadCtx, loadCancel := context.WithTimeout(context.Background(), trafficDur)
	var loadWG sync.WaitGroup
	var bytesMoved, pollReqs, peakConns atomic.Int64

	// Concurrent 4-endpoint webpanel polling.
	pollWorkers := scaledCount(8, 2)
	paths := []string{"/api/overview?traffic=15", "/api/health", "/api/fleet-update/status", "/api/sponsor"}
	for i := range pollWorkers {
		loadWG.Add(1)
		go func(idx int) {
			defer loadWG.Done()
			for loadCtx.Err() == nil {
				req, err := http.NewRequestWithContext(loadCtx, http.MethodGet, wpBase+paths[idx%len(paths)], nil)
				if err != nil {
					return
				}
				req.AddCookie(authCookie)
				res, err := hc.Do(req)
				if err == nil {
					_, _ = io.Copy(io.Discard, res.Body)
					_ = res.Body.Close()
					pollReqs.Add(1)
				}
				tm := time.NewTimer(min(4*time.Second, max(150*time.Millisecond, trafficDur/4)))
				select {
				case <-loadCtx.Done():
					tm.Stop()
					return
				case <-tm.C:
				}
			}
		}(i)
	}

	// Active data traffic across both TCP and StreamTLS tunnels.
	dataWorkers := scaledCount(16, 4)
	var live atomic.Int64
	for i := range dataWorkers {
		loadWG.Add(1)
		go func(idx int) {
			defer loadWG.Done()
			fwd := plainPair.fwdPort
			if idx%2 == 1 {
				fwd = tlsPair.fwdPort
			}
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd))
			bp := stressIOBufPool.Get().(*[]byte)
			defer stressIOBufPool.Put(bp)
			buf := *bp
			for loadCtx.Err() == nil {
				c, err := localDialer(idx, 3*time.Second).DialContext(loadCtx, "tcp4", addr)
				if err != nil {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				updateMax(&peakConns, live.Add(1))
				for loadCtx.Err() == nil {
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					n, err := c.Write(buf)
					if err != nil {
						break
					}
					if _, err := io.ReadFull(c, buf[:n]); err != nil {
						break
					}
					bytesMoved.Add(int64(2 * n))
				}
				_ = c.Close()
				live.Add(-1)
			}
		}(i)
	}

	prof.writeHeapPeak(t)
	loadWG.Wait()
	loadCancel()
	hc.CloseIdleConnections()

	activeEnd := snapshotRuntime()
	prof.stopCPU()
	peakHeap, peakRSS := pt.finish()

	elapsed := max(activeEnd.Wall.Sub(activeStart.Wall).Seconds(), 0.001)
	throughputMiBS := float64(bytesMoved.Load()) / mib / elapsed
	pps := float64(pollReqs.Load()+tgReqs.Load()) / elapsed

	idleWin := min(5*time.Second, *flagDrain)
	idleCPU, idleSnap := measureIdleCPU(idleWin)
	if rem := *flagDrain - idleWin; rem > 0 {
		time.Sleep(rem)
	}

	plainPair.stopAll()
	tlsPair.stopAll()
	cpCancel()
	_ = agentLn.Close()
	tgSrv.CloseClientConnections()
	var extraFailures []string
	if !waitWGTimeout(&cpWG, 10*time.Second) {
		extraFailures = append(extraFailures, "control-plane-shutdown-timeout")
	}
	// Allow brief settlement for notify background goroutines.
	time.Sleep(200 * time.Millisecond)
	postSnap := settledSnapshot()
	prof.writePost(t)

	evaluateAndReport(
		t, "control-plane", "mixed", dataWorkers+pollWorkers, peakConns.Load(), throughputMiBS, pps,
		activeStart, activeEnd, peakHeap, peakRSS, idleCPU, idleSnap, baseSnap, postSnap, extraFailures,
	)
}
