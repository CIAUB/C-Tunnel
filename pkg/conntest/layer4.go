package conntest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"strconv"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/speedtest"
)

// DefaultL4Port is where the Iran responder runs the layer-4 test tunnels.
const DefaultL4Port = 7714

const (
	ctlL4Start       = 'L'
	ctlStealthWS     = 'B' // empty body listens in Iran, two-byte port dials Kharej
	ctlCarrierDirect = 'C'
	ctlL4Measure     = 'M'
	ctlL4Read        = 'N'
	ctlL4ReadV2      = 'O'
	ctlL4Stop        = 'S'
)

const (
	l4Running = 1
	l4Done    = 2
	l4Failed  = 3
	l4Measure = 45 * time.Second
	l4Idle    = 2 * time.Minute

	l4PhaseEcho     = 0
	l4PhaseUpload   = 1
	l4PhaseDownload = 2
	l4SpeedStreams  = 4
)

func l4Token(token []byte) string {
	sum := sha256.Sum256(append([]byte("ctunnel-conntest-l4|"), token...))
	return hex.EncodeToString(sum[:])
}

// packL4 packs state (2b), received (6b), rtt*10 (12b), jitter*10 (10b),
// down (17b), and up (17b) into 64 bits (legacy v1 format).
func packL4(state int, received int, rttMs, jitterMs, down, up float64) uint64 {
	clamp := func(v float64, bits uint) uint64 {
		if v < 0 || math.IsNaN(v) {
			return 0
		}
		return uint64(math.Min(v, float64(uint64(1)<<bits-1)))
	}
	return uint64(state)<<62 |
		clamp(float64(received), 6)<<56 |
		clamp(rttMs*10, 12)<<44 |
		clamp(jitterMs*10, 10)<<34 |
		clamp(down, 17)<<17 |
		clamp(up, 17)
}

func unpackL4(v uint64) (state, received int, rttMs, jitterMs, down, up float64) {
	return int(v >> 62),
		int(v >> 56 & 63),
		float64(v>>44&(1<<12-1)) / 10,
		float64(v>>34&(1<<10-1)) / 10,
		float64(v >> 17 & (1<<17 - 1)),
		float64(v & (1<<17 - 1))
}

// packL4V2 packs state (2b), phase (2b), received (4b), rtt*10 (12b),
// jitter*10 (10b), down*10 (17b, 0.1 Mbps up to 13.1 Gbps), and up*10 (17b).
func packL4V2(state, phase, received int, rttMs, jitterMs, down, up float64) uint64 {
	clamp := func(v float64, bits uint) uint64 {
		if v < 0 || math.IsNaN(v) {
			return 0
		}
		return uint64(math.Min(math.Round(v), float64(uint64(1)<<bits-1)))
	}
	return uint64(state&3)<<62 |
		uint64(phase&3)<<60 |
		clamp(float64(received), 4)<<56 |
		clamp(rttMs*10, 12)<<44 |
		clamp(jitterMs*10, 10)<<34 |
		clamp(down*10, 17)<<17 |
		clamp(up*10, 17)
}

func unpackL4V2(v uint64) (state, phase, received int, rttMs, jitterMs, down, up float64) {
	return int(v >> 62),
		int(v >> 60 & 3),
		int(v >> 56 & 15),
		float64(v>>44&(1<<12-1)) / 10,
		float64(v>>34&(1<<10-1)) / 10,
		float64(v>>17&(1<<17-1)) / 10,
		float64(v&(1<<17-1)) / 10
}

type l4Responder struct {
	datagrams bool
	ctx       context.Context
	mu        sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	stats     *l4.Stats
	fwd       int
	result    uint64
	resultV2  uint64
	started   map[uint32]bool
	idle      *time.Timer

	startNonce  uint32
	startResult uint64
}

func (r *Responder) controlL4(cmd byte, arg uint16, nonce uint32, body []byte, remoteIP string) uint64 {
	r.l4ControlMu.Lock()
	defer r.l4ControlMu.Unlock()
	t := &r.l4
	switch cmd {
	case ctlL4Start, ctlStealthWS, ctlCarrierDirect:
		t.mu.Lock()
		if t.startNonce == nonce && t.startNonce != 0 {
			v := t.startResult
			t.mu.Unlock()
			return v
		}
		t.mu.Unlock()
		var err error
		switch cmd {
		case ctlL4Start:
			err = r.startL4(string(body), int(arg))
		case ctlStealthWS:
			err = r.startStealthWS(remoteIP, body, int(arg))
		case ctlCarrierDirect:
			err = r.startCarrierDirect(remoteIP, int(arg), append([]byte(nil), body...))
		}
		var v uint64
		if err != nil {
			log.Printf("connection test: start %c: %v", cmd, err)
			v = 1
		}
		t.mu.Lock()
		t.startNonce, t.startResult = nonce, v
		t.mu.Unlock()
		return v
	case ctlL4Stop:
		r.stopL4()
		return 0
	case ctlL4Measure:
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.started == nil {
			t.started = map[uint32]bool{}
		}
		if t.stats == nil || t.fwd == 0 || t.started[nonce] || len(t.started) > 64 {
			return 0
		}
		t.started[nonce] = true
		t.result = packL4(l4Running, 0, 0, 0, 0, 0)
		t.resultV2 = packL4V2(l4Running, l4PhaseEcho, 0, 0, 0, 0, 0)
		go r.measureL4(t.ctx, t.stats, t.fwd, t.datagrams)
		return 0
	case ctlL4Read:
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.result
	case ctlL4ReadV2:
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.resultV2
	}
	return 0
}

// ValidHost accepts a unicast IPv4 or IPv6 literal usable without a zone.
func ValidHost(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
}

func (r *Responder) startL4(transport string, target int) error {
	if !validL4(transport) || r.l4Port.Load() <= 0 || target < 1 || target > 65535 {
		return errors.New("bad layer-4 request")
	}
	cfg := l4.Config{
		Role:      "iran",
		Transport: transport,
		Port:      int(r.l4Port.Load()),
		Token:     l4Token(r.token),
		Profile:   catalog.ProfileTurbo,
	}
	if m, _ := catalog.LookupMethod(transport); m.RequiresPinnedTLS() {
		if r.identity == "" || r.pairKey == "" {
			return errors.New("missing test listener identity")
		}
		cfg.StreamIdentityPath, cfg.Token = r.identity, r.pairKey
	}
	return r.launchL4(cfg, target)
}

// This command has a fixed carrier and can only dial the control peer.
func (r *Responder) startStealthWS(remoteIP string, body []byte, target int) error {
	cfg := l4.Config{Role: "iran", Transport: "stealth-ws", Port: int(r.l4Port.Load()), Token: l4Token(r.token), Profile: catalog.ProfileTurbo}
	if len(body) == 2 {
		cfg.Direct, cfg.RemoteIP, cfg.Port = true, remoteIP, int(binary.BigEndian.Uint16(body))
	} else if len(body) != 0 {
		return errors.New("bad stealth-ws payload")
	}
	if !ValidHost(remoteIP) || cfg.Port < 1 || cfg.Port > 65535 || target < 1 || target > 65535 {
		return errors.New("bad stealth-ws request")
	}
	return r.launchL4(cfg, target)
}

func (r *Responder) launchL4(cfg l4.Config, target int) error {
	r.stopL4()
	fwd, err := freeForwardPort()
	if err != nil {
		return err
	}
	cfg.Forwards = []l4.Forward{{Listen: fwd, Target: target}}
	ctx, cancel := context.WithCancel(r.ctx)
	st := &l4.Stats{}
	ready := make(chan struct{})
	cfg.OnReady = func() { close(ready) }
	done, errc := make(chan struct{}), make(chan error, 1)
	go func() {
		defer close(done)
		errc <- l4.Run(ctx, cfg, st)
	}()
	select {
	case err := <-errc:
		cancel()
		if err == nil {
			err = errors.New("the layer-4 test tunnel stopped at once")
		}
		return err
	case <-ready:
	case <-time.After(time.Second):
		cancel()
		return errors.New("test tunnel did not start in time")
	}
	t := &r.l4
	t.mu.Lock()
	t.ctx, t.datagrams = ctx, cfg.StreamIdentityPath != ""
	t.cancel, t.done, t.stats, t.fwd, t.result, t.resultV2 = cancel, done, st, fwd, 0, 0
	t.idle = time.AfterFunc(l4Idle, r.stopL4)
	t.mu.Unlock()
	return nil
}

func (r *Responder) startCarrierDirect(remoteIP string, remotePort int, prefix []byte) error {
	if !ValidHost(remoteIP) || remotePort < 1 || remotePort > 65535 || len(prefix) == 0 || len(prefix) > 64 {
		return errors.New("bad direct carrier request")
	}
	r.stopL4()
	ctx, cancel := context.WithCancel(r.ctx)
	st := &l4.Stats{}
	done := make(chan struct{})
	t := &r.l4
	t.mu.Lock()
	t.ctx, t.datagrams = ctx, false
	t.cancel, t.done, t.stats, t.fwd = cancel, done, st, 0
	t.result = packL4(l4Running, 0, 0, 0, 0, 0)
	t.resultV2 = packL4V2(l4Running, l4PhaseEcho, 0, 0, 0, 0, 0)
	t.idle = time.AfterFunc(l4Idle, r.stopL4)
	t.mu.Unlock()
	addr := net.JoinHostPort(remoteIP, strconv.Itoa(remotePort))
	go r.measureCarrierDirect(ctx, done, st, addr, prefix)
	return nil
}

// Existing readers treat l4Failed as a failed row. Updated readers also use
// its echo count and rates to recover the successful direction of a partial run.
func (r *Responder) setL4Result(st *l4.Stats, state, phase, recv int, rtt, jitter, down, up float64) {
	v1State, v2State := state, state
	if state == l4Done {
		if recv == 0 || down < 1 || up < 1 {
			v1State = l4Failed
		}
		if recv == 0 || math.Round(down*10) == 0 || math.Round(up*10) == 0 {
			v2State = l4Failed
		}
	}
	r.l4.mu.Lock()
	defer r.l4.mu.Unlock()
	if r.l4.stats == st {
		r.l4.result = packL4(v1State, recv, rtt, jitter, down, up)
		r.l4.resultV2 = packL4V2(v2State, phase, recv, rtt, jitter, down, up)
	}
}

func (r *Responder) measureCarrierDirect(ctx context.Context, done chan struct{}, st *l4.Stats, addr string, prefix []byte) {
	defer close(done)
	mctx, cancel := context.WithTimeout(ctx, l4Measure)
	defer cancel()
	rtts := speedtest.CarrierPayloadRTTLive(mctx, addr, prefix, Probes, 20*time.Millisecond, func(_ int, cur []float64) {
		avg, jit := stats(cur)
		r.setL4Result(st, l4Running, l4PhaseEcho, len(cur), avg, jit, 0, 0)
	})
	received := len(rtts)
	rtt, jitter := stats(rtts)
	var down, up float64
	if received > 0 {
		var liveDown, liveUp float64
		// On Iran dialing Kharej: 'U' sends Iran→Kharej (= Kharej Download, stored in up slot)
		// and 'D' receives Kharej→Iran (= Kharej Upload, stored in down slot).
		r.setL4Result(st, l4Running, l4PhaseDownload, received, rtt, jitter, 0, 0)
		down, up, _ = speedtest.MeasureCarrierPayloadLive(mctx, addr, prefix, 200*time.Millisecond, 800*time.Millisecond, func(dir byte, mbps float64) {
			if dir == 'U' {
				liveUp = mbps
				r.setL4Result(st, l4Running, l4PhaseDownload, received, rtt, jitter, liveDown, liveUp)
			} else {
				liveDown = mbps
				r.setL4Result(st, l4Running, l4PhaseUpload, received, rtt, jitter, liveDown, liveUp)
			}
		})
	}
	r.setL4Result(st, l4Done, l4PhaseUpload, received, rtt, jitter, down, up)
}

func (r *Responder) stopL4() {
	t := &r.l4
	t.mu.Lock()
	cancel, done, idle := t.cancel, t.done, t.idle
	t.cancel, t.done, t.stats, t.idle = nil, nil, nil, nil
	t.mu.Unlock()
	if idle != nil {
		idle.Stop()
	}
	if cancel != nil {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

func (r *Responder) measureL4(parent context.Context, st *l4.Stats, fwd int, datagrams bool) {
	deadline := time.Now().Add(4 * time.Second)
	for st.Links.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(40 * time.Millisecond)
	}
	if st.Links.Load() == 0 {
		r.setL4Result(st, l4Failed, l4PhaseEcho, 0, 0, 0, 0, 0)
		return
	}
	ctx, cancel := context.WithTimeout(parent, l4Measure)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwd))
	progress := func(_ int, cur []float64) {
		curRTT, curJit := stats(cur)
		r.setL4Result(st, l4Running, l4PhaseEcho, len(cur), curRTT, curJit, 0, 0)
	}
	var rtts []float64
	if datagrams {
		rtts = datagramRTTs(ctx, addr, progress)
	} else {
		rtts, _ = speedtest.EchoRTTsLive(addr, Probes, progress)
	}
	received := len(rtts)
	rtt, jitter := stats(rtts)
	var down, up float64
	if received > 0 {
		var liveDown, liveUp float64
		// Run Iran 'D' first (= Kharej Upload), then Iran 'U' (= Kharej Download)
		// so the Kharej panel consistently observes Upload → Download across all methods.
		// Measure both directions independently with 4 streams so one slow direction
		// never cancels the other.
		r.setL4Result(st, l4Running, l4PhaseUpload, received, rtt, jitter, 0, 0)
		d, errD := speedtest.MeasureDirectionNLive(ctx, addr, 'D', l4SpeedStreams, 350*time.Millisecond, 1100*time.Millisecond, func(_ byte, mbps float64) {
			liveDown = mbps
			r.setL4Result(st, l4Running, l4PhaseUpload, received, rtt, jitter, liveDown, liveUp)
		})
		if errD == nil {
			down = d
		}
		// Let previous direction's streams close cleanly before opening the next set.
		select {
		case <-ctx.Done():
		case <-time.After(80 * time.Millisecond):
		}
		r.setL4Result(st, l4Running, l4PhaseDownload, received, rtt, jitter, down, 0)
		u, errU := speedtest.MeasureDirectionNLive(ctx, addr, 'U', l4SpeedStreams, 350*time.Millisecond, 1100*time.Millisecond, func(_ byte, mbps float64) {
			liveUp = mbps
			r.setL4Result(st, l4Running, l4PhaseDownload, received, rtt, jitter, down, liveUp)
		})
		if errU == nil {
			up = u
		}
	}
	r.setL4Result(st, l4Done, l4PhaseDownload, received, rtt, jitter, down, up)
}

func validL4(transport string) bool {
	m, ok := catalog.LookupMethod(transport)
	return ok && !m.Legacy && transport == m.Name && m.L4()
}

func (r *Responder) SetL4Port(port int) { r.l4Port.Store(int32(port)) }

func FreeL4Port() int {
	if p, err := freeForwardPort(); err == nil {
		return p
	}
	return DefaultL4Port
}

func freeForwardPort() (int, error) {
	for i := 0; i < 20; i++ {
		p, err := freePort()
		if err == nil && portFree("udp4", p) {
			return p, nil
		}
	}
	return 0, errors.New("no free TCP/UDP forward port")
}

func Ports() (udp, tcp, l4 int) { return PortsFor("127.0.0.1") }
func PortsFor(host string) (udp, tcp, l4 int) {
	taken := map[int]bool{}
	pick := func(def int, nets ...string) int {
		for p := def; p < def+500 && p <= 65535; p++ {
			if taken[p] {
				continue
			}
			ok := true
			for _, n := range nets {
				ok = ok && portFree(network(n, host), p)
			}
			if ok {
				taken[p] = true
				return p
			}
		}
		return def
	}
	udp = pick(DefaultUDPPort, "udp")
	tcp = pick(speedtest.DefaultSpeedPort, "tcp")
	l4 = pick(DefaultL4Port, "tcp", "udp")
	return udp, tcp, l4
}

func portFree(network string, port int) bool {
	addr := ":" + strconv.Itoa(port)
	if network == "udp4" || network == "udp6" {
		c, err := net.ListenPacket(network, addr)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp4", ":0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// Hold both sockets while choosing the port. A free TCP port may already
// be occupied by an unrelated UDP service.
func listenTestTarget(datagrams bool) (net.Listener, *net.UDPConn, error) {
	for range 20 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		if !datagrams {
			return ln, nil, nil
		}
		echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ln.Addr().(*net.TCPAddr).Port})
		if err == nil {
			return ln, echo, nil
		}
		ln.Close()
	}
	return nil, nil, errors.New("no local port for the TCP/UDP echo server")
}

func (s *session) measureL4(ctx context.Context, l Link, transport string) Result {
	return s.measureL4Live(ctx, l, transport, nil)
}

func (s *session) measureL4Live(ctx context.Context, l Link, method string, onLive func(phase string, r *Result)) Result {
	transport := stripMethodPrefix(method)
	m, _ := catalog.LookupMethod(transport)
	row := Result{Method: method, Family: string(m.Family), Mode: "REVERSE", Sent: Probes}
	cmd := byte(ctlL4Start)
	payload := []byte(method)
	switch method {
	case "stealth-ws", "rev+stealth-ws":
		cmd, payload = ctlStealthWS, nil
		if method == "stealth-ws" {
			row.Mode = "DIRECT"
		}
	default:
		if !validL4(method) {
			row.Skipped = "unsupported layer-4 transport"
			return row
		}
	}
	ln, echo, err := listenTestTarget(m.RequiresPinnedTLS())
	if err != nil {
		row.Error = err.Error()
		return row
	}
	if echo != nil {
		defer echo.Close()
	}
	_, stopSpeed := speedtest.ServeListener(ln)
	defer stopSpeed()
	target := ln.Addr().(*net.TCPAddr).Port

	var nonce [4]byte
	newNonce := func() [4]byte { _, _ = rand.Read(nonce[:]); return nonce }

	cctx, cancel := context.WithCancel(ctx)
	cerr := make(chan error, 1)
	khStarted := false
	stopKharej := func() {
		cancel()
		if khStarted {
			select {
			case <-cerr:
			case <-time.After(5 * time.Second):
			}
		}
	}

	cfg := l4.Config{
		Role: "kharej", Transport: transport, Port: l.L4Port, RemoteIP: l.Host,
		Token: l4Token(s.token), Profile: catalog.ProfileTurbo,
		Forwards: []l4.Forward{{Listen: target, Target: target}},
	}
	if m.RequiresPinnedTLS() {
		if l.Pin == "" || l.PairKey == "" {
			cancel()
			row.Skipped = "missing test listener identity"
			return row
		}
		cfg.StreamPin, cfg.Token = l.Pin, l.PairKey
		go serveDatagramEcho(echo)
	}
	startKharej := func() {
		khStarted = true
		go func() { cerr <- l4.Run(cctx, cfg, &l4.Stats{}) }()
	}
	if method == "stealth-ws" {
		cfg.Direct, cfg.Port, cfg.RemoteIP = true, FreeL4Port(), ""
		payload = binary.BigEndian.AppendUint16(nil, uint16(cfg.Port))
		ready := make(chan struct{})
		cfg.OnReady = func() { close(ready) }
		startKharej()
		select {
		case <-cerr:
			cancel()
			row.Error = "stealth-ws listener stopped"
			return row
		case <-ready:
		case <-ctx.Done():
			stopKharej()
			return row
		case <-time.After(time.Second):
			stopKharej()
			row.Error = "stealth-ws listener did not start in time"
			return row
		}
	}
	// An out-of-range index prevents older responders acknowledging unknown commands.
	v, ok := s.controlMsg(ctx, cmd, 0xff, uint16(target), newNonce(), payload)
	if !ok || v != 0 {
		stopKharej()
		if !ok && cmd == ctlStealthWS {
			row.Skipped = "the Iran server did not answer the stealth-ws request"
		} else if !ok {
			row.Error = "the Iran server did not answer"
		} else {
			row.Error = fmt.Sprintf("the Iran server could not start %s on port %d", method, cfg.Port)
		}
		return row
	}
	if !khStarted {
		startKharej()
	}
	defer func() {
		stopKharej()
		s.controlMsg(context.Background(), ctlL4Stop, 0, 0, newNonce(), nil)
	}()

	if _, ok := s.controlMsg(ctx, ctlL4Measure, 0, 0, newNonce(), nil); !ok {
		row.Error = "the Iran server did not answer"
		return row
	}
	return s.pollL4Result(ctx, row, cerr, newNonce, onLive)
}

func (s *session) pollL4Result(ctx context.Context, row Result, cerr <-chan error, newNonce func() [4]byte, onLive func(phase string, r *Result)) Result {
	useV2 := true
	end := time.Now().Add(l4Measure + 15*time.Second)
	for time.Now().Before(end) {
		if !sleep(ctx, 80*time.Millisecond) {
			return row
		}
		if cerr != nil {
			select {
			case err := <-cerr:
				if err != nil && ctx.Err() == nil {
					row.Error = "layer-4 client: " + err.Error()
					return row
				}
			default:
			}
		}
		var state, phaseCode, received int
		var rtt, jitter, down, up float64
		if useV2 {
			v, ok := s.controlMsg(ctx, ctlL4ReadV2, 0, 0, newNonce(), nil)
			if !ok || v == 0 {
				useV2 = false
			} else {
				state, phaseCode, received, rtt, jitter, down, up = unpackL4V2(uint64(v))
			}
		}
		if !useV2 {
			v, ok := s.controlMsg(ctx, ctlL4Read, 0, 0, newNonce(), nil)
			if !ok {
				continue
			}
			state, received, rtt, jitter, down, up = unpackL4(uint64(v))
			if up > 0 {
				phaseCode = l4PhaseDownload
			} else if down > 0 {
				phaseCode = l4PhaseUpload
			}
		}
		switch state {
		case l4Running:
			if onLive != nil {
				live := row
				live.Received, live.RTTms, live.JitterMs, live.DownMbps, live.UpMbps = received, rtt, jitter, up, down
				phase := "echo"
				switch phaseCode {
				case l4PhaseUpload:
					phase = "upload"
				case l4PhaseDownload:
					phase = "download"
				}
				onLive(phase, &live)
			}
		case l4Failed, l4Done:
			row.Received, row.RTTms, row.JitterMs = received, rtt, jitter
			if received > 0 {
				// The responder measures from Iran, opposite to the report.
				row.setThroughput(up, down)
			} else {
				row.DownloadStatus, row.UploadStatus = directionNotMeasured, directionNotMeasured
			}
			return row
		}
	}
	row.Error = "no result from the Iran server"
	return row
}

// measureCarrierDirectLive runs a real DIRECT stealth-tcp carrier probe where
// Kharej listens on a fresh TCP port and Iran dials out to Kharej with TLS 1.3
// record framing. Returns supported=false when the Iran server is older and
// does not recognize ctlCarrierDirect.
func (s *session) measureCarrierDirectLive(ctx context.Context, method string, onLive func(phase string, sent, recv int, rtt, jit, rx, tx float64)) (Result, bool) {
	spec, _ := catalog.LookupMethod(stripMethodPrefix(method))
	row := Result{Method: method, Family: string(spec.Family), Mode: "DIRECT", Sent: Probes}
	ln, err := net.Listen(network("tcp", s.host.String()), ":0")
	if err != nil {
		row.Error = "no local port for direct carrier server"
		return row, true
	}
	_, stopSpeed := speedtest.ServeListener(ln)
	defer stopSpeed()
	khPort := ln.Addr().(*net.TCPAddr).Port

	var nonce [4]byte
	newNonce := func() [4]byte { _, _ = rand.Read(nonce[:]); return nonce }
	prefix := []byte("stealth-tcp\x00\x17\x03\x03\x00\x20")
	v, ok := s.controlMsg(ctx, ctlCarrierDirect, 0xff, uint16(khPort), newNonce(), prefix)
	if !ok {
		return Result{}, false
	}
	if v != 0 {
		row.Error = "the Iran server could not start the direct stealth-tcp test"
		return row, true
	}
	defer s.controlMsg(context.Background(), ctlL4Stop, 0, 0, newNonce(), nil)

	res := s.pollL4Result(ctx, row, nil, newNonce, func(phase string, r *Result) {
		if onLive != nil {
			onLive(phase, r.Sent, r.Received, r.RTTms, r.JitterMs, r.DownMbps, r.UpMbps)
		}
	})
	return res, true
}

// Only the ephemeral backend uses loopback. The datagrams travel through
// the real paired transport between hosts, alongside the TCP speed streams.
func serveDatagramEcho(c *net.UDPConn) {
	var b [33]byte
	for {
		n, from, err := c.ReadFromUDP(b[:])
		if err != nil {
			return
		}
		if n == 32 && from.IP.IsLoopback() {
			_, _ = c.WriteToUDP(b[:n], from)
		}
	}
}

func datagramRTTs(ctx context.Context, addr string, progress func(int, []float64)) []float64 {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return nil
	}
	defer c.Close()
	var msg [32]byte
	var reply [33]byte
	var samples []float64
	for i := 0; i < Probes && ctx.Err() == nil; i++ {
		if _, err = rand.Read(msg[:]); err != nil {
			return samples
		}
		start := time.Now()
		_ = c.SetDeadline(start.Add(1500 * time.Millisecond))
		if _, err = c.Write(msg[:]); err == nil {
			for {
				n, err := c.Read(reply[:])
				if err != nil {
					break
				}
				if bytes.Equal(reply[:n], msg[:]) {
					samples = append(samples, float64(time.Since(start).Microseconds())/1000)
					break
				}
			}
		}
		progress(i+1, samples)
	}
	return samples
}
