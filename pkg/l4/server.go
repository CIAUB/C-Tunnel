package l4

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"ctunnel/pkg/atlas"
	"ctunnel/pkg/catalog"
)

const (
	streamWait           = 5 * time.Second
	headerWriteTimeout   = 5 * time.Second
	pingWriteTimeout     = 2 * time.Second
	forwardRetryEvery    = 5 * time.Second
	pingInterval         = 20 * time.Second
	idleRead             = 60 * time.Second
	udpIdle              = 2 * time.Minute
	maxUDPFlows          = 4096
	maxPool              = 1024
	maxInFlightDials     = 64
	maxPendingPerIP      = 256
	maxPending           = 1024
	maxActiveTCPForwards = 8192
	minMaxMuxSessions    = 64
	healthyResetWindow   = 10 * time.Second
)

type admission struct {
	mu    sync.Mutex
	total int
	perIP map[string]int
}

func (a *admission) take(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.perIP == nil {
		a.perIP = map[string]int{}
	}
	if a.total >= maxPending || a.perIP[ip] >= maxPendingPerIP {
		return false
	}
	a.total++
	a.perIP[ip]++
	return true
}

func (a *admission) release(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total--
	if a.perIP[ip]--; a.perIP[ip] <= 0 {
		delete(a.perIP, ip)
	}
}

func sourceIP(c net.Conn) string {
	if a := c.RemoteAddr(); a != nil {
		if h, _, err := net.SplitHostPort(a.String()); err == nil {
			return h
		}
		return a.String()
	}
	return ""
}

// Stats counts what the tunnel carried: Up is Kharej to Iran (what users
// download), Down is Iran to Kharej.
type Stats struct {
	Up, Down  atomic.Int64
	Links     atomic.Int64
	PeerIP    atomic.Value
	dialError atomic.Value // stores DialError
	atlas     atomic.Pointer[atlas.Session]
}

// SetDialError records the latest classified dial/TLS/handshake/auth error.
func (s *Stats) SetDialError(stage, reason string) {
	if s == nil {
		return
	}
	s.dialError.Store(DialError{Stage: stage, Reason: reason})
}

// LastDialError returns the latest classified dial/TLS/handshake/auth error.
func (s *Stats) LastDialError() DialError {
	if s == nil {
		return DialError{}
	}
	v, _ := s.dialError.Load().(DialError)
	return v
}

// SetPeerIP records the latest verified peer IP so ICMP status probes can
// measure real latency even on passive listener tunnels.
func (s *Stats) SetPeerIP(ip string) {
	if p := net.ParseIP(ip); p != nil && !p.IsUnspecified() {
		s.PeerIP.Store(p.String())
	}
}

// GetPeerIP returns the latest recorded peer IP, or "".
func (s *Stats) GetPeerIP() string {
	v, _ := s.PeerIP.Load().(string)
	return v
}

func smuxConfig() *smux.Config { return smuxConfigFor("") }

func smuxConfigFor(profile string) *smux.Config {
	prof := profileTuning(profile)
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 10 * time.Second
	c.KeepAliveTimeout = 35 * time.Second
	c.MaxFrameSize = 65535
	c.MaxReceiveBuffer = prof.smuxRecvBuf
	c.MaxStreamBuffer = prof.smuxStreamBuf
	return c
}

// Run runs one tunnel end until ctx ends or the tunnel port cannot be used.
func Run(ctx context.Context, cfg Config, st *Stats) error {
	if err := cfg.check(); err != nil {
		return err
	}
	if st == nil {
		st = &Stats{}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if cfg.Role == "iran" {
		return (&server{cfg: &cfg, st: st, limDown: newRateLimiter(cfg.RateMbps), limUp: newRateLimiter(cfg.RateMbps)}).run(ctx)
	}
	return (&client{cfg: &cfg, st: st, limDown: newRateLimiter(cfg.RateMbps), limUp: newRateLimiter(cfg.RateMbps)}).run(ctx)
}

type pooledConn struct {
	peerRun context.Context
	c       net.Conn
	runID   [runIDLen]byte
	auth    *sessionAuth
	pingGen uint64
}

type muxSession struct {
	sess  carrierMux
	runID [runIDLen]byte
	auth  *sessionAuth
}

type server struct {
	cfg     *Config
	st      *Stats
	guard   *PeerGuard
	pool    connStack
	limDown *rateLimiter
	limUp   *rateLimiter

	mu       sync.Mutex
	sessions []muxSession
	next     int
	ready    chan struct{}
	runID    [runIDLen]byte
	busy     atomic.Int64
	pinging  atomic.Int64
	pingGen  atomic.Uint64

	poolRun       context.Context
	retirePoolRun context.CancelFunc

	directMu sync.Mutex
	inFlight int
	refill   chan struct{}

	logMu   sync.Mutex
	lastErr time.Time

	pending admission
}

func (s *server) logErr(format string, args ...any) {
	s.logMu.Lock()
	if time.Since(s.lastErr) > 10*time.Second {
		s.lastErr = time.Now()
		s.cfg.Logf(format, args...)
	}
	s.logMu.Unlock()
}

func (s *server) triggerRefill() {
	if s.refill == nil {
		return
	}
	select {
	case s.refill <- struct{}{}:
	default:
	}
}

func (s *server) claimDirectSlot() bool {
	s.directMu.Lock()
	defer s.directMu.Unlock()
	if s.pool.len()+int(s.pinging.Load())+s.inFlight >= s.cfg.Pool {
		return false
	}
	s.inFlight++
	return true
}

func (s *server) releaseDirectSlot() {
	s.directMu.Lock()
	if s.inFlight > 0 {
		s.inFlight--
	}
	s.directMu.Unlock()
}

func (s *server) countLinks() {
	if !Mux(s.cfg.Transport) {
		s.st.Links.Store(int64(s.pool.len()) + s.pinging.Load() + s.busy.Load())
	}
}

func (s *server) carry(fn func()) {
	if Mux(s.cfg.Transport) {
		fn()
		return
	}
	s.busy.Add(1)
	s.countLinks()
	fn()
	s.busy.Add(-1)
	s.countLinks()
}

func (s *server) run(ctx context.Context) error {
	s.ready = make(chan struct{})
	s.refill = make(chan struct{}, 1)
	s.guard = NewPeerGuard(s.cfg.Token, s.cfg.StrictAuth, s.cfg.PeerPinPath)
	var closers []func()
	var closersMu sync.Mutex
	var closed bool
	addCloser := func(fn func()) {
		closersMu.Lock()
		if closed {
			closersMu.Unlock()
			fn()
			return
		}
		closers = append(closers, fn)
		closersMu.Unlock()
	}
	defer func() {
		closersMu.Lock()
		closed = true
		list := append([]func(){}, closers...)
		closers = nil
		closersMu.Unlock()
		for _, c := range list {
			c()
		}
	}()

	var ln listener
	if !s.cfg.Direct {
		var err error
		ln, err = listen(s.cfg)
		if err != nil {
			return fmt.Errorf("tunnel port %d: %w", s.cfg.Port, err)
		}
		defer ln.Close()
	}

	for _, f := range s.cfg.Forwards {
		s.startForwardPort(ctx, f, addCloser)
	}
	if len(s.cfg.Forwards) == 0 {
		s.cfg.Logf("warning: no forwarded ports configured; add ports in Edit -> Forwarded Ports so user traffic can pass")
	}
	if s.cfg.LocalSocket != "" {
		ul, err := listenUnix(s.cfg.LocalSocket)
		if err != nil {
			s.cfg.Logf("socket %s not served: %v", s.cfg.LocalSocket, err)
		} else {
			addCloser(func() { _ = ul.Close(); _ = os.Remove(s.cfg.LocalSocket) })
			go s.serveLocal(ctx, ul)
		}
	}
	if s.cfg.ProbeSocket != "" {
		pl, err := listenUnix(s.cfg.ProbeSocket)
		if err != nil {
			s.cfg.Logf("probe socket %s not served: %v", s.cfg.ProbeSocket, err)
		} else {
			addCloser(func() { _ = pl.Close(); _ = os.Remove(s.cfg.ProbeSocket) })
			go s.serveProbe(ctx, pl)
		}
	}
	if !Mux(s.cfg.Transport) {
		go s.keepPool(ctx)
	} else if s.cfg.Direct || s.cfg.Transport == "pck" {
		go s.sendPeerHeartbeat(ctx)
	}

	if s.cfg.OnReady != nil {
		s.cfg.OnReady()
	}
	if s.cfg.Direct {
		return s.dialDirect(ctx)
	}

	s.cfg.Logf("%s listening on %d, forwarding %d port(s)", s.cfg.Transport, s.cfg.Port, len(s.cfg.Forwards))
	go func() { <-ctx.Done(); ln.Close() }()
	acceptAttempt := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if !waitCtx(ctx, retryBackoff(acceptAttempt, acceptErrBase, acceptErrCap)) {
				return nil
			}
			acceptAttempt++
			continue
		}
		acceptAttempt = 0
		ip := sourceIP(c)
		if !s.pending.take(ip) {
			c.Close()
			continue
		}
		go s.admit(ctx, c, ip)
	}
}

// TCP and UDP have independent port ownership and retry lifetimes.
func (s *server) startForwardPort(ctx context.Context, f Forward, addCloser func(func())) {
	bind := func(network string, listen func() error) {
		err := listen()
		if err == nil {
			return
		}
		s.cfg.Logf("forwarded %s port %d busy (%v); retrying every %s", network, f.Listen, err, forwardRetryEvery)
		go func() {
			ticker := time.NewTicker(forwardRetryEvery)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if listen() == nil {
						s.cfg.Logf("forwarded %s port %d bound after retry", network, f.Listen)
						return
					}
				}
			}
		}()
	}
	bind("TCP", func() error {
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(f.Listen))
		if err != nil {
			return err
		}
		addCloser(func() { _ = ln.Close() })
		go s.serveTCP(ctx, ln, f.Target)
		return nil
	})
	bind("UDP", func() error {
		uc, err := net.ListenUDP("udp", &net.UDPAddr{Port: f.Listen})
		if err != nil {
			return err
		}
		if s.cfg.Transport == "udpmux" || s.cfg.Transport == catalog.MethodAtlas {
			// Absorb bursts before dispatch to the per-flow queues.
			_ = uc.SetReadBuffer(1 << 20)
		}
		addCloser(func() { _ = uc.Close() })
		go s.serveUDP(ctx, uc, f.Target)
		return nil
	})
}

// dialDirect runs on the Iran server when cfg.Direct is true: Iran dials out to
// Kharej to maintain the connection pool or multiplexed sessions.
func (s *server) dialDirect(ctx context.Context) error {
	var runID [runIDLen]byte
	_, _ = rand.Read(runID[:])
	n := s.cfg.Pool
	if Mux(s.cfg.Transport) {
		n = s.cfg.Conns
	}
	s.cfg.Logf("%s direct to %s:%d, %d connection(s), forwarding %d port(s)", s.cfg.Transport, s.cfg.RemoteIP, s.cfg.Port, n, len(s.cfg.Forwards))
	var wg sync.WaitGroup
	dialOnce := func() (net.Conn, *sessionAuth, error) {
		return dialAndHandshake(ctx, s.cfg, s.guard, runID)
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			attempt := 0
			for ctx.Err() == nil {
				if !Mux(s.cfg.Transport) {
					if !s.claimDirectSlot() {
						if !waitDirectSlot(ctx, s.refill) {
							return
						}
						continue
					}
					// Cascade wakeup so parallel refill workers dial concurrently when multiple slots are free.
					s.triggerRefill()
					c, auth, err := dialOnce()
					if err != nil {
						s.releaseDirectSlot()
						if ctx.Err() == nil {
							s.cfg.recordDialError(s.st, err)
						}
						if !isExpectedPeerClose(err) && ctx.Err() == nil {
							s.logErr("direct connect to %s:%d: %v", s.cfg.RemoteIP, s.cfg.Port, err)
						}
						if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
							return
						}
						attempt++
						continue
					}
					pushed := s.pool.push(pooledConn{c: c, runID: runID, auth: auth, pingGen: s.pingGen.Load()})
					s.releaseDirectSlot()
					if !pushed {
						_ = c.Close()
						if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
							return
						}
						attempt++
						continue
					}
					attempt = 0
					s.countLinks()
					s.signal()
					continue
				}
				c, auth, err := dialOnce()
				if err != nil {
					if ctx.Err() == nil {
						s.cfg.recordDialError(s.st, err)
					}
					if !isExpectedPeerClose(err) && ctx.Err() == nil {
						s.logErr("direct connect to %s:%d: %v", s.cfg.RemoteIP, s.cfg.Port, err)
					}
					if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
						return
					}
					attempt++
					continue
				}
				sess, err := newCarrierMux(c, true, s.cfg.Profile)
				if err != nil {
					c.Close()
					if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
						return
					}
					attempt++
					continue
				}
				connectedAt := time.Now()
				if evicted := s.appendMuxSession(muxSession{sess: sess, runID: runID, auth: auth}); evicted != nil {
					_ = evicted.Close()
				}
				s.st.Links.Add(1)
				s.signal()
				waitMuxClosed(ctx, sess)
				s.removeMuxSession(sess)
				s.st.Links.Add(-1)
				if time.Since(connectedAt) >= healthyResetWindow {
					attempt = 0
				}
				if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
					return
				}
				attempt++
			}
		}()
	}
	wg.Wait()
	return nil
}

func (s *server) admit(ctx context.Context, c net.Conn, ip string) {
	c, runID, auth, err := s.cfg.acceptCarrier(ctx, c, s.guard)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.recordDialError(s.st, err)
		}
		if !isExpectedPeerClose(err) && ctx.Err() == nil {
			s.logErr("handshake from %s: %v", ip, err)
		}
		c.Close()
		waitCtx(ctx, time.Second)
		s.pending.release(ip)
		return
	}
	s.pending.release(ip)
	s.st.SetPeerIP(ip)
	// A zero run ID is an authenticated status probe, not a new session.
	if (s.cfg.Transport == catalog.MethodAtlas || s.cfg.Transport == catalog.MethodHelios || s.cfg.Transport == catalog.MethodFakeTCP) && runID == [runIDLen]byte{} {
		c.Close()
		return
	}
	peerRun := s.adopt(ctx, runID)
	if !Mux(s.cfg.Transport) {
		if !s.pool.push(pooledConn{c: c, runID: runID, auth: auth, peerRun: peerRun, pingGen: s.pingGen.Load()}) {
			c.Close()
			return
		}
		s.countLinks()
		s.signal()
		return
	}
	sess, err := s.cfg.authenticatedMux(c, false, s.st)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.recordDialError(s.st, err)
		}
		s.logErr("multiplexed session: %v", err)
		c.Close()
		return
	}
	if evicted := s.appendMuxSession(muxSession{sess: sess, runID: runID, auth: auth}); evicted != nil {
		_ = evicted.Close()
	}
	s.st.Links.Add(1)
	s.signal()
	go func() {
		waitMuxClosed(ctx, sess)
		s.removeMuxSession(sess)
		s.st.Links.Add(-1)
	}()
}

func (s *server) maxMuxSessions() int {
	return max(minMaxMuxSessions, s.cfg.Conns*8)
}

func (s *server) appendMuxSession(m muxSession) carrierMux {
	s.mu.Lock()
	var evicted carrierMux
	if len(s.sessions) >= s.maxMuxSessions() {
		evicted = s.sessions[0].sess
		copy(s.sessions, s.sessions[1:])
		s.sessions[len(s.sessions)-1] = muxSession{}
		s.sessions = s.sessions[:len(s.sessions)-1]
	}
	s.sessions = append(s.sessions, m)
	s.mu.Unlock()
	return evicted
}

func (s *server) removeMuxSession(sess carrierMux) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.sessions {
		if x.sess == sess {
			copy(s.sessions[i:], s.sessions[i+1:])
			s.sessions[len(s.sessions)-1] = muxSession{}
			s.sessions = s.sessions[:len(s.sessions)-1]
			return true
		}
	}
	return false
}

// waitMuxClosed blocks until ctx is canceled or the peer closes the underlying
// carrier. For smux sessions, CloseChan only fires after KeepAliveTimeout,
// whereas AcceptStream returns immediately on socket read or protocol errors.
func waitMuxClosed(ctx context.Context, sess carrierMux) {
	if sm, ok := sess.(smuxCarrier); ok {
		stop := context.AfterFunc(ctx, func() { _ = sm.Close() })
		defer stop()
		for {
			st, err := sm.AcceptStream()
			if err != nil {
				_ = sm.Close()
				return
			}
			_ = st.Close()
		}
	}
	select {
	case <-sess.CloseChan():
	case <-ctx.Done():
		_ = sess.Close()
	}
}

// adopt drops stale connections from an earlier peer process when the peer
// reconnects with a new non-zero runID.
func (s *server) adopt(ctx context.Context, runID [runIDLen]byte) context.Context {
	var zero [runIDLen]byte
	if runID == zero {
		return nil
	}
	s.mu.Lock()
	if s.runID == runID {
		peerRun := s.poolRun
		s.mu.Unlock()
		return peerRun
	}
	if !Mux(s.cfg.Transport) {
		if s.retirePoolRun != nil {
			s.retirePoolRun()
		}
		s.poolRun, s.retirePoolRun = context.WithCancel(ctx)
	}
	peerRun := s.poolRun
	hadPrev := s.runID != zero
	s.runID = runID
	var stale []carrierMux
	kept := s.sessions[:0]
	for _, m := range s.sessions {
		if m.runID != zero && m.runID != runID {
			stale = append(stale, m.sess)
		} else {
			kept = append(kept, m)
		}
	}
	clear(s.sessions[len(kept):])
	s.sessions = kept
	s.mu.Unlock()

	dropped := s.pool.dropExcept(runID) + len(stale)
	for _, sess := range stale {
		_ = sess.Close()
	}
	if hadPrev && dropped > 0 {
		s.cfg.Logf("the Kharej server restarted: dropped %d connection(s) of its last run", dropped)
	}
	s.countLinks()
	return peerRun
}

func (s *server) signal() {
	s.mu.Lock()
	close(s.ready)
	s.ready = make(chan struct{})
	s.mu.Unlock()
}

// These clients cannot open a fresh connection to probe the peer. An idle
// multiplexed tunnel therefore sends the same authenticated ping as the pool.
func (s *server) sendPeerHeartbeat(ctx context.Context) {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.st.Links.Load() > 0 {
				if stream, err := s.stream(ctx, streamTarget{kind: kindPing, port: 0}); err == nil {
					_ = stream.Close()
				}
			}
		}
	}
}

func (s *server) keepPool(ctx context.Context) {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.pool.close()
			return
		case <-t.C:
		}
		s.pingPoolOnce()
	}
}

// pingPoolOnce pings idle pooled connections in bounded concurrent batches so
// at least half of the pool remains available to incoming user streams at all
// times, and a single stalled socket never blocks healthy connections.
func (s *server) pingPoolOnce() {
	total := s.pool.len()
	if total == 0 {
		return
	}
	gen := s.pingGen.Add(1)
	batchSize := max(1, total/2)
	for {
		batch := s.pool.popOldestDue(gen, batchSize)
		if len(batch) == 0 {
			return
		}
		s.pinging.Add(int64(len(batch)))
		alive := make([]bool, len(batch))
		var wg sync.WaitGroup
		for i := range batch {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				pc := batch[idx]
				if !pooledAlive(pc.c) {
					_ = pc.c.Close()
					return
				}
				_ = pc.c.SetWriteDeadline(time.Now().Add(pingWriteTimeout))
				err := writeHeaderAuth(pc.c, pc.auth, streamTarget{kind: kindPing})
				_ = pc.c.SetWriteDeadline(time.Time{})
				if err != nil {
					_ = pc.c.Close()
					return
				}
				alive[idx] = true
			}(i)
		}
		wg.Wait()
		keep := make([]pooledConn, 0, len(batch))
		for i, ok := range alive {
			if ok {
				pc := batch[i]
				pc.pingGen = gen
				keep = append(keep, pc)
			}
		}
		s.mu.Lock()
		curRun := s.runID
		s.mu.Unlock()
		s.pool.putUnder(keep)
		var zero [runIDLen]byte
		if curRun != zero {
			s.pool.dropExcept(curRun)
		}
		s.pinging.Add(-int64(len(batch)))
		s.countLinks()
		if len(keep) > 0 {
			s.signal()
		}
		if len(keep) < len(batch) {
			s.triggerRefill()
		}
	}
}

func (s *server) stream(ctx context.Context, target streamTarget) (net.Conn, error) {
	c, _, err := s.streamWithPeer(ctx, target)
	return c, err
}

func (s *server) streamWithPeer(ctx context.Context, target streamTarget) (net.Conn, context.Context, error) {
	deadline := time.NewTimer(streamWait)
	defer deadline.Stop()
	var retry <-chan time.Time
	failAttempt := 0
	for {
		s.mu.Lock()
		wait := s.ready
		s.mu.Unlock()
		if c, auth, peerRun := s.take(); c != nil {
			// A carrier removed from the idle pool can still be negotiating
			// when a replacement process authenticates. Wake only its setup.
			var stop func() bool
			if peerRun != nil {
				stop = context.AfterFunc(peerRun, func() { abortCarrier(c) })
			}
			_ = c.SetDeadline(time.Now().Add(headerWriteTimeout))
			err := s.cfg.writeTarget(c, auth, target)
			if stop != nil {
				stop()
			}
			_ = c.SetDeadline(time.Time{})
			if err == nil {
				if target.kind == kindUDP {
					dc, derr := datagramFlow(c, true)
					return dc, peerRun, derr
				}
				return s.cfg.frameMuxTCP(c, target.kind), peerRun, nil
			}
			c.Close()
			// Opening another stream on the same legacy mux cannot change
			// its authenticated policy. Fail this stream without spinning.
			if errors.Is(err, ErrUnsealedTarget) {
				return nil, nil, err
			}
			if failAttempt == 0 {
				failAttempt++
				select {
				case <-ctx.Done():
					return nil, nil, ctx.Err()
				case <-deadline.C:
					return nil, nil, err
				default:
				}
				continue
			}
			backoff := retryBackoff(failAttempt-1, 5*time.Millisecond, 100*time.Millisecond)
			failAttempt++
			bt := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				bt.Stop()
				return nil, nil, ctx.Err()
			case <-deadline.C:
				bt.Stop()
				return nil, nil, err
			case <-bt.C:
			}
			continue
		}
		if retry == nil && (s.cfg.Transport == catalog.MethodQUICDatagram || s.cfg.Transport == catalog.MethodAtlas || s.cfg.Transport == catalog.MethodHelios) {
			// Stream credit can replenish without changing the link set.
			ticker := time.NewTicker(25 * time.Millisecond)
			defer ticker.Stop()
			retry = ticker.C
		}
		select {
		case <-wait:
		case <-retry:
		case <-deadline.C:
			return nil, nil, errors.New("no connection from the Kharej server")
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
}

func pooledAlive(c net.Conn) bool {
	if kc, ok := c.(*kcpConn); ok {
		return kc.idle() < 3*kcpKeepalive
	}
	if mk, ok := c.(*managedKCPConn); ok && mk.isKCPFramed() {
		return mk.idle() < 3*kcpKeepalive
	}
	return !socketClosed(c)
}

func (s *server) take() (net.Conn, *sessionAuth, context.Context) {
	if !Mux(s.cfg.Transport) {
		for {
			pc, ok := s.pool.pop()
			if !ok {
				s.countLinks()
				s.triggerRefill()
				return nil, nil, nil
			}
			s.countLinks()
			s.triggerRefill()
			if pooledAlive(pc.c) {
				return pc.c, pc.auth, pc.peerRun
			}
			_ = pc.c.Close()
		}
	}
	var stack [8]muxSession
	s.mu.Lock()
	n := len(s.sessions)
	if n == 0 {
		s.mu.Unlock()
		return nil, nil, nil
	}
	var snap []muxSession
	if n <= len(stack) {
		snap = stack[:n]
	} else {
		snap = make([]muxSession, n)
	}
	copy(snap, s.sessions)
	start := s.next % n
	if start < 0 {
		start += n
	}
	s.next = (start + 1) % n
	s.mu.Unlock()
	for i := range snap {
		m := snap[(start+i)%n]
		if st, err := m.sess.OpenStream(); err == nil {
			return st, m.auth, nil
		}
	}
	return nil, nil, nil
}

func waitDirectSlot(ctx context.Context, refill <-chan struct{}) bool {
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-refill:
		return true
	case <-t.C:
		return true
	}
}

func (s *server) serveTCP(ctx context.Context, ln net.Listener, target int) {
	sem := make(chan struct{}, maxActiveTCPForwards)
	acceptAttempt := 0
	for {
		u, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !waitCtx(ctx, retryBackoff(acceptAttempt, acceptErrBase, acceptErrCap)) {
				return
			}
			acceptAttempt++
			continue
		}
		acceptAttempt = 0
		tuneAppTCP(u)
		select {
		case sem <- struct{}{}:
		default:
			_ = u.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			route, err := s.cfg.forwardTarget(u, target)
			if err != nil {
				s.logErr("forward tcp port -> %d: %v", target, err)
				u.Close()
				return
			}
			st, peerRun, err := s.streamWithPeer(ctx, route)
			if err != nil {
				if ctx.Err() == nil {
					s.logErr("forward tcp port -> %d: %v", target, err)
				}
				u.Close()
				return
			}
			if peerRun != nil {
				stopPeer := context.AfterFunc(peerRun, func() {
					abortCarrier(st)
					_ = u.Close()
				})
				defer stopPeer()
			}
			s.carry(func() { pipe(ctx, u, st, &s.st.Down, &s.st.Up, s.limDown, s.limUp, s.cfg.StreamTLS) })
		}()
	}
}

type udpFlow struct {
	st   net.Conn
	q    *datagramBatch
	last atomic.Int64
}

func (f *udpFlow) close() {
	if f.q != nil {
		f.q.close()
	}
	_ = f.st.Close()
}

// abort releases an expired or canceled flow even when its carrier writer is blocked.
func (f *udpFlow) abort() {
	if f.q != nil {
		f.q.close()
	}
	abortCarrier(f.st)
}

func (f *udpFlow) runWriter(st *Stats) {
	var out []byte
	for {
		var payload int
		var ok bool
		out, payload, ok = f.q.take(out, udpBatchLimit)
		if !ok {
			return
		}
		if _, err := f.st.Write(out); err != nil {
			f.close()
			return
		}
		st.Down.Add(int64(payload))
	}
}

func (s *server) serveUDP(ctx context.Context, pc *net.UDPConn, target int) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	flows := map[netip.AddrPort]*udpFlow{}
	pending := map[netip.AddrPort]bool{}
	// A forward without datagram flows needs no periodic expiry scan.
	const sweep = 30 * time.Second
	t := time.NewTimer(sweep)
	t.Stop()
	register := func(addr netip.AddrPort, f *udpFlow) {
		if len(flows) == 0 {
			t.Reset(sweep)
		}
		flows[addr] = f
	}
	go func() {
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				mu.Lock()
				active := flows
				flows = nil
				mu.Unlock()
				for _, f := range active {
					f.abort()
				}
				return
			case <-t.C:
			}
			cut := time.Now().Add(-udpIdle).UnixNano()
			var expired []*udpFlow
			mu.Lock()
			for k, f := range flows {
				if f.last.Load() < cut {
					delete(flows, k)
					expired = append(expired, f)
				}
			}
			if len(flows) > 0 {
				t.Reset(sweep)
			}
			mu.Unlock()
			for _, f := range expired {
				f.abort()
			}
		}
	}()
	receive := func(f *udpFlow, addr netip.AddrPort) {
		st := f.st
		s.carry(func() {
			bp := dgramBufs.Get().(*[]byte)
			defer dgramBufs.Put(bp)
			rbuf := (*bp)[:65535]
			for {
				p, err := readDatagram(st, rbuf)
				if err != nil {
					break
				}
				f.last.Store(time.Now().UnixNano())
				s.st.Up.Add(int64(len(p)))
				_, _ = pc.WriteToUDPAddrPort(p, addr)
			}
			f.close()
		})
		mu.Lock()
		if flows[addr] == f {
			delete(flows, addr)
		}
		mu.Unlock()
	}
	bp := dgramBufs.Get().(*[]byte)
	defer dgramBufs.Put(bp)
	buf := (*bp)[:65535]
	readAttempt := 0
	for {
		n, addr, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !waitCtx(ctx, retryBackoff(readAttempt, readErrBase, readErrCap)) {
				return
			}
			readAttempt++
			continue
		}
		readAttempt = 0
		var evicted *udpFlow
		mu.Lock()
		f := flows[addr]
		if f == nil && !pending[addr] {
			if len(flows)+len(pending) >= maxUDPFlows {
				evicted = takeOldestFlow(flows)
				if evicted == nil {
					mu.Unlock()
					continue
				}
			}
			if s.cfg.Transport == catalog.MethodAtlas {
				// Opening an Atlas stream is local. Install it before dispatching
				// the next packet so a cold flow does not lose its initial burst.
				mu.Unlock()
				if evicted != nil {
					evicted.abort()
				}
				st, auth, _ := s.take()
				if st == nil {
					continue
				}
				_ = st.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
				err := s.cfg.writeTarget(st, auth, streamTarget{kind: kindUDP, port: target})
				_ = st.SetWriteDeadline(time.Time{})
				if err != nil {
					st.Close()
					continue
				}
				stream := st.(*atlas.Stream)
				if err := stream.SetDatagramMode(); err != nil {
					stream.Close()
					continue
				}
				f = &udpFlow{st: stream}
				mu.Lock()
				if flows == nil {
					mu.Unlock()
					stream.Close()
					return
				}
				register(addr, f)
				mu.Unlock()
				go receive(f, addr)
				f.send(buf[:n], s.st)
				continue
			}
			pending[addr] = true
			first := append([]byte(nil), buf[:n]...)
			go func() {
				st, peerRun, err := s.streamWithPeer(ctx, streamTarget{kind: kindUDP, port: target})
				mu.Lock()
				delete(pending, addr)
				if err != nil {
					mu.Unlock()
					return
				}
				if ctx.Err() != nil || flows == nil {
					mu.Unlock()
					abortCarrier(st)
					return
				}
				f := &udpFlow{st: st, q: newDatagramBatch(s.cfg.tuning().udpQueue)}
				f.send(first, s.st)
				register(addr, f)
				mu.Unlock()
				if peerRun != nil {
					stopPeer := context.AfterFunc(peerRun, f.abort)
					defer stopPeer()
				}
				go f.runWriter(s.st)
				receive(f, addr)
			}()
		}
		mu.Unlock()
		if evicted != nil {
			evicted.abort()
		}
		if f != nil {
			f.send(buf[:n], s.st)
		}
	}
}

func takeOldestFlow(flows map[netip.AddrPort]*udpFlow) *udpFlow {
	var oldestKey netip.AddrPort
	var oldestTime int64 = 1<<63 - 1
	for k, f := range flows {
		if t := f.last.Load(); t < oldestTime {
			oldestTime = t
			oldestKey = k
		}
	}
	oldest := flows[oldestKey]
	delete(flows, oldestKey)
	return oldest
}

func (f *udpFlow) send(p []byte, stats *Stats) {
	f.last.Store(time.Now().UnixNano())
	if st, ok := f.st.(*atlas.Stream); ok {
		if st.WriteDatagram(p) == nil {
			stats.Down.Add(int64(len(p)))
		}
		return
	}
	f.q.push(p)
}

type connStack struct {
	mu     sync.Mutex
	closed bool
	items  []pooledConn
}

func (cs *connStack) push(pc pooledConn) bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.closed || len(cs.items) >= maxPool {
		return false
	}
	cs.items = append(cs.items, pc)
	return true
}

func (cs *connStack) pop() (pooledConn, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	n := len(cs.items)
	if n == 0 {
		return pooledConn{}, false
	}
	pc := cs.items[n-1]
	cs.items[n-1] = pooledConn{}
	cs.items = cs.items[:n-1]
	return pc, true
}

func (cs *connStack) len() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return len(cs.items)
}

func (cs *connStack) close() {
	cs.mu.Lock()
	cs.closed = true
	out := cs.items
	cs.items = nil
	cs.mu.Unlock()
	for _, pc := range out {
		abortCarrier(pc.c)
	}
}

// popOldestDue removes and returns up to limit oldest connections whose
// pingGen is older than gen, keeping remaining connections available in cs.
func (cs *connStack) popOldestDue(gen uint64, limit int) []pooledConn {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if limit <= 0 || len(cs.items) == 0 {
		return nil
	}
	var out []pooledConn
	kept := cs.items[:0]
	for _, pc := range cs.items {
		if len(out) < limit && pc.pingGen < gen {
			out = append(out, pc)
		} else {
			kept = append(kept, pc)
		}
	}
	clear(cs.items[len(kept):])
	cs.items = kept
	return out
}

func (cs *connStack) putUnder(pcs []pooledConn) {
	if len(pcs) == 0 {
		return
	}
	cs.mu.Lock()
	// Older entries go below freshly accepted connections. Release overflow
	// outside the pool lock so a closing carrier cannot stall other streams.
	discard := pcs
	if !cs.closed {
		n := max(0, len(pcs)+len(cs.items)-maxPool)
		discard = pcs[:n]
		combined := make([]pooledConn, 0, len(pcs)-n+len(cs.items))
		combined = append(combined, pcs[n:]...)
		cs.items = append(combined, cs.items...)
	}
	cs.mu.Unlock()
	for _, pc := range discard {
		abortCarrier(pc.c)
	}
}

func (cs *connStack) dropExcept(runID [runIDLen]byte) int {
	cs.mu.Lock()
	var zero [runIDLen]byte
	kept := cs.items[:0]
	var dropped []net.Conn
	for _, pc := range cs.items {
		if pc.runID != zero && pc.runID != runID {
			dropped = append(dropped, pc.c)
		} else {
			kept = append(kept, pc)
		}
	}
	clear(cs.items[len(kept):])
	cs.items = kept
	cs.mu.Unlock()
	for _, c := range dropped {
		abortCarrier(c)
	}
	return len(dropped)
}

func listenUnix(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return ln, nil
}

func (s *server) serveLocal(ctx context.Context, ln net.Listener) {
	sem := make(chan struct{}, maxActiveTCPForwards)
	acceptAttempt := 0
	for {
		u, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !waitCtx(ctx, retryBackoff(acceptAttempt, acceptErrBase, acceptErrCap)) {
				return
			}
			acceptAttempt++
			continue
		}
		acceptAttempt = 0
		select {
		case sem <- struct{}{}:
		default:
			_ = u.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			_ = u.SetDeadline(time.Now().Add(5 * time.Second))
			var hdr [2]byte
			if _, err := io.ReadFull(u, hdr[:]); err != nil {
				u.Close()
				return
			}
			_ = u.SetDeadline(time.Time{})
			target := int(binary.BigEndian.Uint16(hdr[:]))
			st, err := s.stream(ctx, streamTarget{kind: kindTCP, port: target})
			if err != nil {
				u.Close()
				return
			}
			s.carry(func() { pipe(ctx, u, st, &s.st.Down, &s.st.Up, s.limDown, s.limUp, s.cfg.StreamTLS) })
		}()
	}
}

// serveProbe answers active echo/RTT probes on ProbeSocket by opening a real
// kindEcho stream to the peer, sending 16 random bytes, and timing the echo.
func (s *server) serveProbe(ctx context.Context, ln net.Listener) {
	acceptAttempt := 0
	for {
		u, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !waitCtx(ctx, retryBackoff(acceptAttempt, acceptErrBase, acceptErrCap)) {
				return
			}
			acceptAttempt++
			continue
		}
		acceptAttempt = 0
		go func() {
			defer u.Close()
			_ = u.SetDeadline(time.Now().Add(4 * time.Second))
			pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			t0 := time.Now()
			st, err := s.stream(pctx, streamTarget{kind: kindEcho, port: 0})
			if err != nil {
				_ = json.NewEncoder(u).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			var msg, reply [16]byte
			_, _ = rand.Read(msg[:])
			_ = st.SetDeadline(time.Now().Add(2500 * time.Millisecond))
			_, werr := st.Write(msg[:])
			_, rerr := io.ReadFull(st, reply[:])
			_ = st.Close()
			if werr != nil || rerr != nil || !bytes.Equal(msg[:], reply[:]) {
				_ = json.NewEncoder(u).Encode(map[string]any{"ok": false})
				return
			}
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			if rtt <= 0 {
				rtt = 0.1
			}
			s.st.Down.Add(16)
			s.st.Up.Add(16)
			_ = json.NewEncoder(u).Encode(map[string]any{"ok": true, "rtt_ms": rtt, "peer_verified": true})
		}()
	}
}
