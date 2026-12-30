package l4

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ctunnel/pkg/atlas"
	"ctunnel/pkg/hostip"
)

type client struct {
	cfg     *Config
	st      *Stats
	runID   [runIDLen]byte
	guard   *PeerGuard
	limDown *rateLimiter
	limUp   *rateLimiter

	logMu      sync.Mutex
	lastErr    time.Time
	pending    admission
	idle       atomic.Int64
	busy       atomic.Int64
	dialing    atomic.Int64
	workers    atomic.Int32
	shortDrops atomic.Int64
	demand     chan struct{}
	lastPeer   atomic.Int64
}

func (c *client) run(ctx context.Context) error {
	_, _ = rand.Read(c.runID[:])
	c.guard = NewPeerGuard(c.cfg.Token, c.cfg.StrictAuth, c.cfg.PeerPinPath)
	if c.cfg.Direct {
		return c.listenDirect(ctx)
	}
	closeProbe := c.startProbe(ctx)
	defer closeProbe()
	if c.cfg.OnReady != nil {
		c.cfg.OnReady()
	}
	if Mux(c.cfg.Transport) {
		n := c.cfg.Conns
		c.cfg.Logf("%s to %s:%d, %d connection(s)", c.cfg.Transport, c.cfg.RemoteIP, c.cfg.Port, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); c.muxWorker(ctx) }()
		}
		wg.Wait()
		return nil
	}
	return c.runPool(ctx)
}

// A passive peer publishes its probe socket only once the tunnel port is bound.
func (c *client) startProbe(ctx context.Context) func() {
	if c.cfg.ProbeSocket != "" {
		if pl, err := listenUnix(c.cfg.ProbeSocket); err == nil {
			go c.serveProbe(ctx, pl)
			return func() { _ = pl.Close(); _ = os.Remove(c.cfg.ProbeSocket) }
		}
	}
	return func() {}
}

// runPool maintains a resilient connection pool for plain transports: it keeps
// cfg.Pool steady idle workers and spawns temporary burst workers up to
// maxInFlightDials only when active traffic drains the idle pool.
func (c *client) runPool(ctx context.Context) error {
	base := c.cfg.Pool
	maxBurst := max(c.cfg.tuning().maxBurst, base)
	c.cfg.Logf("%s [%s] to %s:%d, %d connection(s)", c.cfg.Transport, c.cfg.Profile, c.cfg.RemoteIP, c.cfg.Port, base)
	var wg sync.WaitGroup
	spawn := func(n int, burst bool) {
		for i := 0; i < n; i++ {
			if ctx.Err() != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.poolWorker(ctx, burst)
			}()
		}
	}
	// A handoff wakes the burst controller. Idle pools have no polling timer.
	c.demand = make(chan struct{}, 1)
	spawn(base, false)
	lowWater := int64(max(2, base/2))
	timer := time.NewTimer(500 * time.Millisecond)
	timer.Stop()
	defer timer.Stop()
	var check <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-c.demand:
			if check == nil {
				timer.Reset(500 * time.Millisecond)
				check = timer.C
			}
		case <-check:
			check = nil
			cur := int(c.workers.Load())
			if c.busy.Load() > 0 && c.idle.Load() < lowWater && cur < maxBurst {
				add := min(max(4, base/2), maxBurst-cur)
				spawn(add, true)
				timer.Reset(500 * time.Millisecond)
				check = timer.C
			}
		}
	}
}

// listenDirect runs on the Kharej server when cfg.Direct is true: Kharej
// listens on Port, authenticates Iran's connections, and serves every stream
// opened by Iran to 127.0.0.1:Target.
func (c *client) listenDirect(ctx context.Context) error {
	ln, err := listen(c.cfg)
	if err != nil {
		return fmt.Errorf("tunnel port %d: %w", c.cfg.Port, err)
	}
	defer ln.Close()
	closeProbe := c.startProbe(ctx)
	defer closeProbe()
	if c.cfg.OnReady != nil {
		c.cfg.OnReady()
	}
	c.cfg.Logf("%s direct listening on %d", c.cfg.Transport, c.cfg.Port)
	go func() { <-ctx.Done(); ln.Close() }()
	acceptAttempt := 0
	for {
		conn, err := ln.Accept()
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
		ip := sourceIP(conn)
		if !c.pending.take(ip) {
			conn.Close()
			continue
		}
		go c.admitDirect(ctx, conn, ip)
	}
}

func dialAndHandshake(ctx context.Context, cfg *Config, guard *PeerGuard, runID [runIDLen]byte) (net.Conn, *sessionAuth, error) {
	prof := cfg.tuning()
	open := func() (net.Conn, error) {
		conn, err := dial(ctx, cfg)
		if err != nil {
			return nil, err
		}
		tuneCarrierTCP(conn)
		if prof.busyPoll {
			applyBusyPoll(conn)
		}
		return cfg.wrapStreamTLS(ctx, conn, false)
	}

	handshake := func(conn net.Conn, id [runIDLen]byte, magic string) (*sessionAuth, error) {
		stop := context.AfterFunc(ctx, func() { abortCarrier(conn) })
		var auth *sessionAuth
		var err error
		if magic == magicV2 {
			err = clientHandshake(conn, cfg.Token, id)
		} else {
			var key [32]byte
			if guard != nil {
				key = guard.key
			} else {
				key = deriveAuthKey(cfg.Token)
			}
			domain := cfg.authTransport()
			if magic == magicV4 {
				domain = publicTCPDomain(cfg.Transport)
			}
			auth, err = clientHandshakeSealed(conn, key, magic, domain, id)
		}
		stop()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return auth, err
	}

	var zero [runIDLen]byte
	// Prefer legacy immediately only if we already fell back in this run and peer isn't strict/pinned.
	if !cfg.StreamTLS && !cfg.realClientIP() && guard != nil && !guard.Strict() {
		if fb := guard.fallback.Load(); fb == 1 || fb == 2 {
			conn, err := open()
			if err != nil {
				return nil, nil, err
			}
			id := runID
			if fb == 1 {
				id = zero
			}
			if _, err := handshake(conn, id, magicV2); err != nil {
				conn.Close()
				return nil, nil, err
			}
			return conn, nil, nil
		}
	}

	conn, err := open()
	if err != nil {
		return nil, nil, err
	}
	magic := magicV4
	if guard != nil && time.Now().Unix() < guard.v3RetryAt.Load() {
		magic = magicV3
	}
	auth, err := handshake(conn, runID, magic)
	if magic == magicV4 && ctx.Err() == nil && isExpectedPeerClose(err) {
		conn.Close()
		conn, err = open()
		if err != nil {
			return nil, nil, err
		}
		auth, err = handshake(conn, runID, magicV3)
		if err == nil && guard != nil {
			guard.v3RetryAt.Store(time.Now().Add(time.Minute).Unix())
		}
	}
	if err == nil {
		if guard != nil {
			guard.Proved()
		}
		return conn, auth, nil
	}
	conn.Close()

	// Graceful upgrade fallback to CT4\x02 / CT4\x01 only when peer is not strict/pinned
	// and closed during the v3 handshake (typical of an older server).
	if !cfg.StreamTLS && !cfg.realClientIP() && !guard.Strict() && ctx.Err() == nil && isExpectedPeerClose(err) {
		c2, err2 := open()
		if err2 != nil {
			return nil, nil, err2
		}
		if _, err2 = handshake(c2, runID, magicV2); err2 == nil {
			if guard != nil {
				if runID == zero {
					guard.fallback.Store(1)
				} else {
					guard.fallback.Store(2)
				}
			}
			return c2, nil, nil
		}
		c2.Close()

		if runID != zero && ctx.Err() == nil && isExpectedPeerClose(err2) {
			c3, err3 := open()
			if err3 != nil {
				return nil, nil, err3
			}
			if _, err3 = handshake(c3, zero, magicV2); err3 == nil {
				if guard != nil {
					guard.fallback.Store(1)
				}
				return c3, nil, nil
			}
			c3.Close()
			return nil, nil, err3
		}
		return nil, nil, err2
	}
	return nil, nil, err
}

func (c *client) admitDirect(ctx context.Context, conn net.Conn, ip string) {
	conn, _, auth, err := c.cfg.acceptCarrier(ctx, conn, c.guard)
	if err != nil {
		if !isExpectedPeerClose(err) && ctx.Err() == nil {
			c.logErr("direct handshake from %s: %v", ip, err)
		}
		conn.Close()
		waitCtx(ctx, time.Second)
		c.pending.release(ip)
		return
	}
	c.pending.release(ip)
	c.st.SetPeerIP(ip)
	c.lastPeer.Store(time.Now().UnixNano())
	if !Mux(c.cfg.Transport) {
		c.st.Links.Add(1)
		stop := context.AfterFunc(ctx, func() { abortCarrier(conn) })
		for {
			_ = conn.SetReadDeadline(time.Now().Add(idleRead))
			target, err := c.cfg.readTarget(conn, auth)
			if err != nil {
				conn.Close()
				break
			}
			if target.kind == kindPing {
				c.lastPeer.Store(time.Now().UnixNano())
				continue
			}
			_ = conn.SetReadDeadline(time.Time{})
			stop()
			c.serve(ctx, conn, target)
			c.st.Links.Add(-1)
			return
		}
		stop()
		c.st.Links.Add(-1)
		return
	}
	sess, err := newCarrierMux(conn, false, c.cfg.Profile)
	if err != nil {
		conn.Close()
		return
	}
	c.st.Links.Add(1)
	stop := context.AfterFunc(ctx, func() { sess.Close() })
	sem := make(chan struct{}, maxActiveTCPForwards)
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = stream.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			_ = stream.SetReadDeadline(time.Now().Add(handshakeTimeout))
			target, err := c.cfg.readTarget(stream, auth)
			_ = stream.SetReadDeadline(time.Time{})
			if err != nil {
				stream.Close()
				return
			}
			c.serve(ctx, stream, target)
		}()
	}
	stop()
	sess.Close()
	c.st.Links.Add(-1)
}

func (c *client) logErr(format string, args ...any) {
	c.logMu.Lock()
	if time.Since(c.lastErr) > 10*time.Second {
		c.lastErr = time.Now()
		c.cfg.Logf(format, args...)
	}
	c.logMu.Unlock()
}

func (c *client) fail(ctx context.Context, what string, err error, attempt int) {
	if !isExpectedPeerClose(err) && ctx.Err() == nil {
		c.logErr("%s: %v", what, err)
	}
	waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap))
}

func (c *client) connect(ctx context.Context, attempt int) (net.Conn, *sessionAuth, bool) {
	conn, auth, err := dialAndHandshake(ctx, c.cfg, c.guard, c.runID)
	if err != nil {
		if ctx.Err() == nil {
			c.cfg.recordDialError(c.st, err)
		}
		c.fail(ctx, "connect", err, attempt)
		return nil, nil, false
	}
	c.lastPeer.Store(time.Now().UnixNano())
	return conn, auth, true
}

func (c *client) poolWorker(ctx context.Context, burst bool) {
	c.workers.Add(1)
	defer c.workers.Add(-1)
	attempt := 0
	for ctx.Err() == nil {
		if burst && (c.idle.Load() >= int64(c.cfg.Pool) || (c.busy.Load() == 0 && c.idle.Load()+c.dialing.Load() >= int64(c.cfg.Pool))) {
			return
		}
		c.dialing.Add(1)
		if burst && c.busy.Load() == 0 && c.idle.Load()+c.dialing.Load() > int64(c.cfg.Pool) {
			c.dialing.Add(-1)
			return
		}
		conn, auth, ok := c.connect(ctx, attempt)
		c.dialing.Add(-1)
		if !ok {
			if burst {
				return
			}
			attempt++
			continue
		}
		connectedAt := time.Now()
		c.idle.Add(1)
		c.st.Links.Add(1)
		stop := context.AfterFunc(ctx, func() { abortCarrier(conn) })
		handed := false
		for {
			_ = conn.SetReadDeadline(time.Now().Add(idleRead))
			target, err := c.cfg.readTarget(conn, auth)
			if err != nil {
				conn.Close()
				break
			}
			if target.kind == kindPing {
				c.lastPeer.Store(time.Now().UnixNano())
				continue
			}
			_ = conn.SetReadDeadline(time.Time{})
			stop()
			handed = true
			c.idle.Add(-1)
			c.busy.Add(1)
			select {
			case c.demand <- struct{}{}:
			default:
			}
			go func() {
				beforeBytes := c.st.Down.Load() + c.st.Up.Load()
				c.serve(ctx, conn, target)
				if c.st.Down.Load()+c.st.Up.Load() > beforeBytes {
					c.shortDrops.Store(0)
				} else if time.Since(connectedAt) < healthyResetWindow && ctx.Err() == nil {
					c.shortDrops.Add(1)
				}
				c.busy.Add(-1)
				c.st.Links.Add(-1)
			}()
			break
		}
		if !handed {
			stop()
			c.idle.Add(-1)
			c.st.Links.Add(-1)
			if burst {
				return
			}
			// Back off when a peer accepts the handshake and drops immediately
			// instead of spinning in a tight reconnect storm.
			if time.Since(connectedAt) >= healthyResetWindow {
				attempt = 0
			} else {
				if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
					return
				}
				attempt++
			}
		} else if time.Since(connectedAt) >= healthyResetWindow {
			attempt = 0
		} else if attempt > 0 || c.shortDrops.Load() >= 2 {
			if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
				return
			}
			attempt++
		}
		if burst && (c.idle.Load() >= int64(c.cfg.Pool) || (c.busy.Load() == 0 && c.idle.Load()+c.dialing.Load() >= int64(c.cfg.Pool))) {
			return
		}
	}
}

func (c *client) muxWorker(ctx context.Context) {
	attempt := 0
	for ctx.Err() == nil {
		conn, auth, ok := c.connect(ctx, attempt)
		if !ok {
			attempt++
			continue
		}
		sess, err := c.cfg.authenticatedMux(conn, true, c.st)
		if err != nil {
			conn.Close()
			if ctx.Err() == nil {
				c.cfg.recordDialError(c.st, err)
			}
			c.fail(ctx, "session", err, attempt)
			attempt++
			continue
		}
		connectedAt := time.Now()
		c.st.Links.Add(1)
		stop := context.AfterFunc(ctx, func() { sess.Close() })
		sem := make(chan struct{}, maxActiveTCPForwards)
		for {
			stream, err := sess.AcceptStream()
			if err != nil {
				break
			}
			select {
			case sem <- struct{}{}:
			default:
				_ = stream.Close()
				continue
			}
			go func() {
				defer func() { <-sem }()
				_ = stream.SetReadDeadline(time.Now().Add(handshakeTimeout))
				target, err := c.cfg.readTarget(stream, auth)
				_ = stream.SetReadDeadline(time.Time{})
				if err != nil {
					stream.Close()
					return
				}
				c.serve(ctx, stream, target)
			}()
		}
		stop()
		sess.Close()
		c.st.Links.Add(-1)
		if time.Since(connectedAt) >= healthyResetWindow {
			attempt = 0
		}
		if !waitCtx(ctx, retryBackoff(attempt, reconnectBase, reconnectCap)) {
			return
		}
		attempt++
	}
}

func (c *client) backendTargets(port int) []string {
	p := strconv.Itoa(port)
	targets := []string{
		net.JoinHostPort("127.0.0.1", p),
		net.JoinHostPort("::1", p),
	}
	seen := map[string]bool{"127.0.0.1": true, "::1": true}
	addLocal := func(raw string) {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.IsUnspecified() {
			return
		}
		s := ip.String()
		if seen[s] {
			return
		}
		// Only dial addresses that actually belong to this host (loopback or a
		// configured local interface), never arbitrary/external IPs.
		if ip.IsLoopback() || hostip.OnInterface(s) {
			seen[s] = true
			targets = append(targets, net.JoinHostPort(s, p))
		}
	}
	addLocal(c.cfg.LocalIP)
	addLocal(hostip.Local4())
	return targets
}

func (c *client) dialBackendTCP(ctx context.Context, port int) (net.Conn, error) {
	var lastErr error
	dialer := net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}
	for _, addr := range c.backendTargets(port) {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			tuneAppTCP(conn)
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (c *client) dialBackendUDP(port int) (net.Conn, error) {
	var targets []string
	if c.cfg.UDPBackendIPv6 {
		targets = []string{net.JoinHostPort("::1", strconv.Itoa(port))}
	} else {
		targets = c.backendTargets(port)
	}
	var lastErr error
	for _, addr := range targets {
		conn, err := net.Dial("udp", addr)
		if err == nil {
			if c.cfg.Transport == "udpmux" {
				if udp, ok := conn.(*net.UDPConn); ok {
					// Leave headroom for bursts of replies from the backend.
					_ = udp.SetReadBuffer(256 << 10)
				}
			}
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (c *client) serve(ctx context.Context, st net.Conn, target streamTarget) {
	kind, port := target.kind, target.port
	c.lastPeer.Store(time.Now().UnixNano())
	if kind == kindEcho {
		stop := context.AfterFunc(ctx, func() { abortCarrier(st) })
		defer stop()
		defer st.Close()
		_ = st.SetDeadline(time.Now().Add(5 * time.Second))
		var buf [16]byte
		if _, err := io.ReadFull(st, buf[:]); err != nil {
			return
		}
		_, _ = st.Write(buf[:])
		c.st.Down.Add(16)
		c.st.Up.Add(16)
		return
	}
	switch kind {
	case kindTCP, kindTCP4, kindTCP6, kindPublicRaw:
		local, err := c.dialBackendTCP(ctx, port)
		if err != nil {
			c.logErr("backend tcp port %d unreachable: %v", port, err)
			st.Close()
			return
		}
		if target.addressBlock() != nil || kind == kindPublicRaw {
			var buf [proxyPrefixSize + proxyMaxBlock]byte
			header := target.proxyHeader(&buf)
			_ = local.SetWriteDeadline(time.Now().Add(headerWriteTimeout))
			n, err := local.Write(header)
			if err != nil || n != len(header) {
				local.Close()
				st.Close()
				return
			}
			_ = local.SetWriteDeadline(time.Time{})
		}
		st = c.cfg.frameMuxTCP(st, kind)
		pipe(ctx, st, local, &c.st.Down, &c.st.Up, c.limDown, c.limUp, c.cfg.StreamTLS)
	case kindUDP:
		local, err := c.dialBackendUDP(port)
		if err != nil {
			c.logErr("backend udp port %d unreachable: %v", port, err)
			st.Close()
			return
		}
		carrier := st
		stop := context.AfterFunc(ctx, func() { abortCarrier(carrier); _ = local.Close() })
		defer stop()
		datagrams, err := datagramFlow(st, false)
		if err != nil {
			_ = local.Close()
			_ = st.Close()
			return
		}
		st = datagrams
		// Atlas already owns its bounded, expiring send queue.
		direct, managed := st.(*atlas.Stream)
		var q *datagramBatch
		if !managed {
			q = newDatagramBatch(c.cfg.tuning().udpQueue)
			go func() {
				var out []byte
				for {
					var payload int
					var ok bool
					out, payload, ok = q.take(out, udpBatchLimit)
					if !ok {
						return
					}
					if _, err := st.Write(out); err != nil {
						local.Close()
						st.Close()
						return
					}
					c.st.Up.Add(int64(payload))
				}
			}()
		}
		go func() {
			bp := dgramBufs.Get().(*[]byte)
			defer dgramBufs.Put(bp)
			buf := (*bp)[:65535]
			for {
				p, err := readDatagram(st, buf)
				if err != nil {
					break
				}
				c.st.Down.Add(int64(len(p)))
				_, _ = local.Write(p)
			}
			local.Close()
		}()
		bp := dgramBufs.Get().(*[]byte)
		defer dgramBufs.Put(bp)
		buf := (*bp)[:65535]
		for {
			_ = local.SetReadDeadline(time.Now().Add(udpIdle))
			n, err := local.Read(buf)
			if err != nil {
				break
			}
			if managed {
				if direct.WriteDatagram(buf[:n]) != nil {
					break
				}
				c.st.Up.Add(int64(n))
			} else if !q.push(buf[:n]) {
				break
			}
		}
		if q != nil {
			q.close()
		}
		local.Close()
		st.Close()
	default:
		st.Close()
	}
}

func (c *client) serveProbe(ctx context.Context, ln net.Listener) {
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
			if !c.cfg.Direct && c.cfg.RemoteIP != "" && c.cfg.Port > 0 && c.cfg.Transport != "pck" {
				pctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				defer cancel()
				t0 := time.Now()
				var zero [runIDLen]byte
				conn, _, err := dialAndHandshake(pctx, c.cfg, c.guard, zero)
				if err == nil {
					_ = conn.Close()
					rtt := float64(time.Since(t0).Microseconds()) / 1000.0
					if rtt <= 0 {
						rtt = 0.1
					}
					_ = json.NewEncoder(u).Encode(map[string]any{"ok": true, "rtt_ms": rtt, "peer_verified": true})
					return
				}
			}
			if (c.cfg.Direct || c.cfg.Transport == "pck") && c.recentPeer(time.Now()) {
				// A recent peer handshake or authenticated header confirms liveness without an RTT sample.
				_ = json.NewEncoder(u).Encode(map[string]any{"ok": false, "peer_verified": true})
				return
			}
			_ = json.NewEncoder(u).Encode(map[string]any{"ok": false})
		}()
	}
}

func (c *client) recentPeer(now time.Time) bool {
	age := now.Sub(time.Unix(0, c.lastPeer.Load()))
	return c.st.Links.Load() > 0 && age >= 0 && age <= pingInterval+streamWait
}
