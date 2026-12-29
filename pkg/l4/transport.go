package l4

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtaci/kcp-go/v5"
	"golang.org/x/crypto/pbkdf2"

	"ctunnel/pkg/pathctl"
	"ctunnel/pkg/pck"
	"ctunnel/pkg/tcpmss"
)

type listener interface {
	Accept() (net.Conn, error)
	Close() error
}

func listen(cfg *Config) (listener, error) {
	addr := net.JoinHostPort(cfg.Path.LocalHost(), strconv.Itoa(cfg.Port))
	switch cfg.Transport {
	case "tcp", "tcpmux", "atlas", "helios":
		return tcpmss.Listen(addr)
	case "ws", "wsmux", "wss", "wssmux":
		return listenWS(cfg, addr)
	case "pck":
		return listenPCK(cfg)
	case "udp", "udpmux", "game-kcp":
		return listenKCP(cfg, addr)
	case "faketcp":
		return listenFakeTCP(cfg, addr)
	case "quic-datagram":
		return listenQUIC(cfg, addr)
	case "stealth-tcp":
		if cfg.StreamTLS {
			return tcpmss.Listen(addr)
		}
		return listenStealthTCP(cfg, addr)
	case "stealth-ws":
		if cfg.StreamTLS {
			return listenWS(cfg, addr)
		}
		return listenStealthWS(cfg, addr)
	default:
		if isDPIUDPTransport(cfg.Transport) {
			return listenDPIKCP(cfg, addr)
		}
	}
	return nil, errUnknownTransport(cfg.Transport)
}

func dial(ctx context.Context, cfg *Config) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.RemoteIP, strconv.Itoa(cfg.Port))
	switch cfg.Transport {
	case "tcp", "tcpmux", "atlas", "helios":
		return cfg.dialCarrierTCP(ctx, "tcp", addr)
	case "ws", "wsmux", "wss", "wssmux":
		return dialWS(ctx, cfg, addr)
	case "pck":
		return dialPCK(cfg)
	case "udp", "udpmux", "game-kcp":
		return dialKCP(cfg, addr)
	case "faketcp":
		return dialFakeTCP(ctx, cfg, addr)
	case "quic-datagram":
		return dialQUIC(ctx, cfg, addr)
	case "stealth-tcp":
		if cfg.StreamTLS {
			return cfg.dialCarrierTCP(ctx, "tcp", addr)
		}
		return dialStealthTCP(ctx, cfg, addr)
	case "stealth-ws":
		if cfg.StreamTLS {
			return dialWS(ctx, cfg, addr)
		}
		return dialStealthWS(ctx, cfg, addr)
	default:
		if isDPIUDPTransport(cfg.Transport) {
			return dialDPIKCP(cfg, addr)
		}
	}
	return nil, errUnknownTransport(cfg.Transport)
}

func (cfg *Config) dialCarrierTCP(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{LocalAddr: cfg.Path.TCPSource(), Timeout: handshakeTimeout, KeepAlive: 15 * time.Second, Control: tcpmss.Control}
	return d.DialContext(ctx, network, addr)
}

func tlsTransport(t string) bool { return t == "wss" || t == "wssmux" }

// The protected WebSocket buffer fits one complete encrypted record.
const secureWSBufferSize = 17 << 10

type wsListener struct {
	ln      net.Listener
	srv     *http.Server
	conns   chan net.Conn
	done    chan struct{}
	once    sync.Once
	queueMu sync.Mutex
}

func listenWS(cfg *Config, addr string) (listener, error) {
	ln, err := tcpmss.Listen(addr)
	if err != nil {
		return nil, err
	}
	if tlsTransport(cfg.Transport) && cfg.StreamEdge == "" {
		var outer *tls.Config
		if cfg.StreamTLS {
			outer = cfg.streamConfig.Clone()
			outer.NextProtos = []string{"http/1.1"}
		} else {
			cert, err := selfSignedCert(cfg.SNI)
			if err != nil {
				ln.Close()
				return nil, err
			}
			outer = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		}
		ln = tls.NewListener(ln, outer)
	}
	w := &wsListener{ln: ln, conns: make(chan net.Conn, 64), done: make(chan struct{})}
	wsBuf := cfg.tuning().wsBuf
	if cfg.StreamTLS {
		wsBuf = secureWSBufferSize
	}
	up := websocket.Upgrader{ReadBufferSize: wsBuf, WriteBufferSize: wsBuf, CheckOrigin: func(*http.Request) bool { return true }}
	path := cfg.websocketPath()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || !websocket.IsWebSocketUpgrade(r) {
			http.NotFound(rw, r)
			return
		}
		c, err := up.Upgrade(rw, r, nil)
		if err != nil {
			return
		}
		if cfg.StreamTLS {
			// Encrypted records carry up to 16 KiB plus framing. The
			// higher limit also bounds coalesced WebSocket messages.
			c.SetReadLimit(64 << 10)
		}
		w.enqueue(newWSConn(c))
	})
	w.srv = &http.Server{Handler: mux, ReadHeaderTimeout: handshakeTimeout, IdleTimeout: 60 * time.Second}
	if cfg.StreamTLS {
		SetWebSocketAdmission(w.srv, func(c net.Conn) {
			tuneCarrierTCP(c)
			if cfg.tuning().busyPoll {
				applyBusyPoll(c)
			}
		})
	}
	go func() { _ = w.srv.Serve(ln) }()
	return w, nil
}

// SetWebSocketAdmission bounds connections during the outer TLS handshake and
// HTTP upgrade. After hijacking, the caller owns admission for the WebSocket.
// Install it on the HTTP server before serving connections.
func SetWebSocketAdmission(srv *http.Server, tune func(net.Conn)) {
	srv.SetKeepAlivesEnabled(false)
	take := NewPendingHandshakeLimit()
	var admitted sync.Map
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		release := take(c)
		if release == nil {
			_ = carrierSocket(c).Close()
		} else {
			admitted.Store(c, release)
			if tune != nil {
				tune(c)
			}
		}
		return ctx
	}
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateHijacked || state == http.StateClosed {
			if release, ok := admitted.LoadAndDelete(c); ok {
				release.(func())()
			}
		}
	}
}

// NewPendingHandshakeLimit bounds simultaneous unauthenticated peers globally
// and per source. A successful reservation returns its release function.
func NewPendingHandshakeLimit() func(net.Conn) func() {
	var pending admission
	return func(c net.Conn) func() {
		ip := sourceIP(c)
		if !pending.take(ip) {
			return nil
		}
		return func() { pending.release(ip) }
	}
}

func (w *wsListener) enqueue(c net.Conn) {
	w.queueMu.Lock()
	defer w.queueMu.Unlock()
	select {
	case <-w.done:
		_ = carrierSocket(c).Close()
		return
	default:
	}
	select {
	case w.conns <- c:
	default:
		_ = carrierSocket(c).Close()
	}
}

func (w *wsListener) Accept() (net.Conn, error) {
	select {
	case c := <-w.conns:
		return c, nil
	case <-w.done:
		return nil, net.ErrClosed
	}
}

func (w *wsListener) Close() error {
	w.once.Do(func() {
		w.queueMu.Lock()
		defer w.queueMu.Unlock()
		close(w.done)
		for {
			select {
			case c := <-w.conns:
				_ = carrierSocket(c).Close()
			default:
				return
			}
		}
	})
	err := w.srv.Close()
	_ = w.ln.Close()
	return err
}

func dialWS(ctx context.Context, cfg *Config, addr string) (net.Conn, error) {
	host := cfg.SNI
	if host == "" {
		host = cfg.RemoteIP
	}
	scheme := "ws"
	profile := cfg.tuning()
	wsBuf := profile.wsBuf
	if cfg.StreamTLS {
		wsBuf = secureWSBufferSize
	}
	var stopCancel func() bool
	d := websocket.Dialer{
		HandshakeTimeout: handshakeTimeout,
		ReadBufferSize:   wsBuf,
		WriteBufferSize:  wsBuf,
		NetDialContext: func(dialCtx context.Context, network, endpoint string) (net.Conn, error) {
			target := addr
			if cfg.StreamEdge != "" {
				target = endpoint
			}
			c, err := cfg.dialCarrierTCP(dialCtx, network, target)
			if err == nil {
				// The dialer's HTTP upgrade uses the socket deadline. Close
				// it promptly when the caller cancels before that deadline.
				stopCancel = context.AfterFunc(ctx, func() { _ = c.Close() })
				if cfg.StreamTLS {
					tuneCarrierTCP(c)
					if profile.busyPoll {
						applyBusyPoll(c)
					}
				}
			}
			return c, err
		},
	}
	if tlsTransport(cfg.Transport) {
		scheme = "wss"
		switch {
		case cfg.StreamEdge != "":
			d.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		case cfg.StreamTLS:
			d.TLSClientConfig = cfg.streamConfig.Clone()
			d.TLSClientConfig.NextProtos = []string{"http/1.1"}
		default:
			d.TLSClientConfig = &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
		}
	}
	if cfg.StreamEdge != "" {
		host = cfg.StreamEdge
	} else if _, port, _ := net.SplitHostPort(addr); port != "" && host != "" {
		host = net.JoinHostPort(host, port)
	}
	endpoint := scheme + "://" + host + cfg.websocketPath()
	var headers http.Header
	if cfg.StreamTLS {
		endpoint = (&url.URL{Scheme: scheme, Host: host, Path: cfg.websocketPath()}).String()
		headers = http.Header{"User-Agent": {""}}
	}
	c, resp, err := d.DialContext(ctx, endpoint, headers)
	if stopCancel != nil {
		stopCancel()
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	if cfg.StreamTLS {
		c.SetReadLimit(64 << 10)
	}
	return newWSConn(c), nil
}

func selfSignedCert(sni string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := crand.Int(crand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if sni != "" {
		if ip := net.ParseIP(sni); ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		} else {
			tmpl.DNSNames = []string{sni}
		}
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func deriveKCPKey(token string) []byte {
	return pbkdf2.Key([]byte(token), []byte("ctunnel-l4-kcp-v1"), 4096, 32, sha256.New)
}

func kcpBlock(token string) (kcp.BlockCrypt, error) {
	return kcp.NewAESBlockCrypt(deriveKCPKey(token))
}

func (cfg *Config) dialKCPBlock() (kcp.BlockCrypt, error) {
	if cfg.udpDialKey != nil {
		return kcp.NewAESBlockCrypt(cfg.udpDialKey)
	}
	return kcpBlock(cfg.Token)
}

const (
	kcpDefaultWindow = 4096
	kcpPooledWindow  = 1024
	kcpPCKWindow     = 8192
)

func tuneKCP(s *kcp.UDPSession, mtu, window, interval int, immediateACKs bool) {
	s.SetACKNoDelay(immediateACKs)
	if window <= 0 {
		window = kcpDefaultWindow
	}
	if interval <= 0 {
		interval = 10
	}
	s.SetNoDelay(1, interval, 2, 1)
	s.SetWindowSize(window, window)
	s.SetMtu(mtu)
	s.SetStreamMode(true)
	s.SetWriteDelay(false)
}

func tuneKCPGaming(s *kcp.UDPSession, mtu, window, interval int) {
	// Aggressive gaming profile: 3-5ms internal tick, fast resend on 2 dup ACKs,
	// immediate ACK and immediate write flush for minimal jitter.
	if window <= 0 {
		window = 1024
	}
	if interval <= 0 {
		interval = 5
	}
	s.SetNoDelay(1, interval, 2, 1)
	s.SetWindowSize(window, window)
	s.SetMtu(mtu)
	s.SetStreamMode(true)
	s.SetWriteDelay(false)
	s.SetACKNoDelay(true)
}

type pckMetrics interface {
	QueueDrops() uint64
	QueueSent() uint64
}

func startSessionPathCtl(s *kcp.UDPSession, pc net.PacketConn, ceiling int, active func() bool, receivedBytes func() uint64) func() {
	done := make(chan struct{})
	var pm pckMetrics
	if pc != nil {
		pm, _ = pc.(pckMetrics)
	}
	ctl := pathctl.New(pathctl.Config{
		Ceiling:       ceiling,
		Rcv:           ceiling,
		Tick:          10 * time.Millisecond,
		WantBatching:  receivedBytes == nil,
		ReceivedBytes: receivedBytes,
		Active:        active,
		Sessions: func() ([]pathctl.Session, uint64, uint64) {
			var drops, sent uint64
			if pm != nil {
				drops, sent = pm.QueueDrops(), pm.QueueSent()
			}
			return []pathctl.Session{s}, drops, sent
		},
	})
	// Apply initial slow-start send window immediately so the first burst does
	// not flood the peer with a full Ceiling window before pathctl probes RTT.
	s.SetWindowSize(ctl.Window(), ceiling)
	go ctl.Run(done)
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

type managedKCPConn struct {
	net.Conn
	stop func()
}

func (m *managedKCPConn) CloseWrite() error {
	if cw, ok := m.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return m.Close()
}

func (m *managedKCPConn) idle() time.Duration {
	if kc, ok := m.Conn.(*kcpConn); ok {
		return kc.idle()
	}
	return 0
}

func (m *managedKCPConn) isKCPFramed() bool {
	_, ok := m.Conn.(*kcpConn)
	return ok
}

func (m *managedKCPConn) Close() error {
	if m.stop != nil {
		m.stop()
	}
	return m.Conn.Close()
}

func (m *managedKCPConn) abort() {
	if m.stop != nil {
		m.stop()
	}
	abortCarrier(m.Conn)
}

type udpMuxKCPConn struct {
	managedKCPConn
	receivedBytes atomic.Uint64
}

func newUDPMuxKCPConn(s *kcp.UDPSession, window, interval int) *udpMuxKCPConn {
	ic := newIdleKCPConn(s, interval)
	c := &udpMuxKCPConn{managedKCPConn: managedKCPConn{Conn: ic}}
	c.stop = startSessionPathCtl(s, nil, window, ic.pathActive, c.receivedBytes.Load)
	return c
}

func (c *udpMuxKCPConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.receivedBytes.Add(uint64(n))
	}
	return n, err
}

type kcpListener struct {
	ln       *kcp.Listener
	conn     net.PacketConn
	mtu      int
	window   int
	interval int
	frame    bool
	udpMux   bool
	gaming   bool
	once     sync.Once
}

func (cfg *Config) pckOptions() pck.Options {
	if cfg.Path.Local.IsValid() {
		return pck.Options{LocalIP: cfg.LocalIP, PeerIP: cfg.RemoteIP, StrictPath: true}
	}
	return pck.Options{}
}

func listenPCK(cfg *Config) (listener, error) {
	block, err := kcpBlock(cfg.Token)
	if err != nil {
		return nil, err
	}
	pc, err := pck.ListenWithOptions(uint16(cfg.Port), cfg.Token, cfg.pckOptions())
	if err != nil {
		return nil, err
	}
	ln, err := kcp.ServeConn(block, 0, 0, pc)
	if err != nil {
		pc.Close()
		return nil, err
	}
	prof := cfg.tuning()
	return &kcpListener{ln: ln, conn: pc, mtu: pck.KCPMTU(pc, pck.DefaultKCPMTU), window: prof.kcpPCKWindow, interval: prof.kcpInterval}, nil
}

func listenKCP(cfg *Config, addr string) (listener, error) {
	block, err := kcpBlock(cfg.Token)
	if err != nil {
		return nil, err
	}
	prof := cfg.tuning()
	if cfg.Transport == "game-kcp" {
		uaddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		uc, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			return nil, err
		}
		_ = uc.SetReadBuffer(prof.kcpSockBuf)
		_ = uc.SetWriteBuffer(prof.kcpSockBuf)
		applyGamingUDPQoS(uc)
		ln, err := kcp.ServeConn(block, 0, 0, uc)
		if err != nil {
			uc.Close()
			return nil, err
		}
		return &kcpListener{ln: ln, conn: uc, mtu: kcpUDPMTU, window: prof.kcpGameWindow, interval: prof.kcpGameTick, gaming: true}, nil
	}
	ln, err := kcp.ListenWithOptions(addr, block, 0, 0)
	if err != nil {
		return nil, err
	}
	_ = ln.SetReadBuffer(prof.kcpSockBuf)
	_ = ln.SetWriteBuffer(prof.kcpSockBuf)
	win := prof.kcpWindow
	if cfg.Transport == "udp" {
		win = min(win, kcpPooledWindow)
	}
	return &kcpListener{ln: ln, mtu: kcpUDPMTU, window: win, interval: prof.kcpInterval, frame: cfg.Transport == "udp", udpMux: cfg.Transport == "udpmux"}, nil
}

func (k *kcpListener) Accept() (net.Conn, error) {
	s, err := k.ln.AcceptKCP()
	if err != nil {
		return nil, err
	}
	if k.gaming {
		tuneKCPGaming(s, k.mtu, k.window, k.interval)
		return &managedKCPConn{Conn: newIdleKCPConn(s, k.interval)}, nil
	}
	tuneKCP(s, k.mtu, k.window, k.interval, k.udpMux)
	if k.frame {
		kc := newKCPConn(s)
		stop := startSessionPathCtl(s, k.conn, k.window, kc.txActive, nil)
		return &managedKCPConn{Conn: kc, stop: stop}, nil
	}
	if k.udpMux {
		return newUDPMuxKCPConn(s, k.window, k.interval), nil
	}
	ic := newIdleKCPConn(s, k.interval)
	stop := startSessionPathCtl(s, k.conn, k.window, ic.pathActive, nil)
	return &managedKCPConn{Conn: ic, stop: stop}, nil
}

func (k *kcpListener) Close() error {
	var err error
	k.once.Do(func() {
		err = k.ln.Close()
		if k.conn != nil {
			_ = k.conn.Close()
		}
	})
	return err
}

func dialPCK(cfg *Config) (net.Conn, error) {
	block, err := cfg.dialKCPBlock()
	if err != nil {
		return nil, err
	}
	pc, err := pck.DialWithOptions(cfg.RemoteIP, uint16(cfg.Port), cfg.Token, cfg.pckOptions())
	if err != nil {
		return nil, err
	}
	var conv [4]byte
	if _, err := crand.Read(conv[:]); err != nil {
		pc.Close()
		return nil, err
	}
	raddr := &net.UDPAddr{IP: net.ParseIP(cfg.RemoteIP), Port: cfg.Port}
	s, err := kcp.NewConn4(binary.LittleEndian.Uint32(conv[:]), raddr, block, 0, 0, true, pc)
	if err != nil {
		pc.Close()
		return nil, err
	}
	prof := cfg.tuning()
	tuneKCP(s, pck.KCPMTU(pc, pck.DefaultKCPMTU), prof.kcpPCKWindow, prof.kcpInterval, false)
	ic := newIdleKCPConn(s, prof.kcpInterval)
	stop := startSessionPathCtl(s, pc, prof.kcpPCKWindow, ic.pathActive, nil)
	return &managedKCPConn{Conn: ic, stop: stop}, nil
}

// The caller owns the KCP session, which also closes its underlying UDP socket.
func dialUDPKCP(cfg *Config, addr string, block kcp.BlockCrypt) (*kcp.UDPSession, error) {
	if cfg.Transport != "game-kcp" && !cfg.Path.Local.IsValid() {
		return kcp.DialWithOptions(addr, block, 0, 0)
	}
	remote, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uc, err := net.ListenUDP("udp", cfg.Path.UDPSource(0))
	if err != nil {
		return nil, err
	}
	if cfg.Transport == "game-kcp" {
		prof := cfg.tuning()
		_ = uc.SetReadBuffer(prof.kcpSockBuf)
		_ = uc.SetWriteBuffer(prof.kcpSockBuf)
		applyGamingUDPQoS(uc)
	}
	var conv [4]byte
	if _, err := crand.Read(conv[:]); err != nil {
		uc.Close()
		return nil, err
	}
	session, err := kcp.NewConn4(binary.LittleEndian.Uint32(conv[:]), remote, block, 0, 0, true, uc)
	if err != nil {
		uc.Close()
	}
	return session, err
}

func dialKCP(cfg *Config, addr string) (net.Conn, error) {
	block, err := cfg.dialKCPBlock()
	if err != nil {
		return nil, err
	}
	prof := cfg.tuning()
	s, err := dialUDPKCP(cfg, addr, block)
	if err != nil {
		return nil, err
	}
	if cfg.Transport == "game-kcp" {
		tuneKCPGaming(s, kcpUDPMTU, prof.kcpGameWindow, prof.kcpGameTick)
		return &managedKCPConn{Conn: newIdleKCPConn(s, prof.kcpGameTick)}, nil
	}
	_ = s.SetReadBuffer(prof.kcpSockBuf)
	_ = s.SetWriteBuffer(prof.kcpSockBuf)
	win := prof.kcpWindow
	if cfg.Transport == "udp" {
		win = min(win, kcpPooledWindow)
	}
	udpMux := cfg.Transport == "udpmux"
	tuneKCP(s, kcpUDPMTU, win, prof.kcpInterval, udpMux)
	if cfg.Transport == "udp" {
		kc := newKCPConn(s)
		stop := startSessionPathCtl(s, nil, win, kc.txActive, nil)
		return &managedKCPConn{Conn: kc, stop: stop}, nil
	}
	if udpMux {
		return newUDPMuxKCPConn(s, win, prof.kcpInterval), nil
	}
	ic := newIdleKCPConn(s, prof.kcpInterval)
	stop := startSessionPathCtl(s, nil, win, ic.pathActive, nil)
	return &managedKCPConn{Conn: ic, stop: stop}, nil
}
