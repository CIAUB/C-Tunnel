// Package l4 implements layer-4 stream transports (both Reverse and Direct):
// tcp, tcpmux, pck, ws, wsmux, wss, wssmux, udp, udpmux.
//
// In Reverse mode (default), Iran listens on Port and Kharej dials out to Iran.
// In Direct mode (Config.Direct == true), Iran dials out to Kharej on Port and
// Kharej listens on Port. In both modes, Iran listens on the user-facing
// forwarded ports (Forwards) and Kharej delivers each stream to 127.0.0.1:Target.
package l4

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/crypto"
	"ctunnel/pkg/hostip"
)

// Transports lists the transport names in the order the panel offers them.
var Transports = []string{"tcp", "tcpmux", "pck", "ws", "wsmux", "wss", "wssmux", "udp", "udpmux", "game-kcp", catalog.MethodQUICDatagram, catalog.MethodAtlas, catalog.MethodHelios, catalog.MethodFakeTCP}

// Mux reports whether transport multiplexes streams over a few connections.
func Mux(transport string) bool {
	if m, ok := catalog.LookupMethod(transport); ok && m.SupportsNoInterface() {
		return true
	}
	return transport == "tcpmux" || transport == "wsmux" || transport == "wssmux" || transport == "pck" || transport == "udpmux" || transport == "game-kcp" || transport == catalog.MethodQUICDatagram || transport == catalog.MethodAtlas || transport == catalog.MethodHelios || transport == catalog.MethodFakeTCP
}

func validTransport(t string) bool {
	for _, x := range Transports {
		if x == t {
			return true
		}
	}
	m, ok := catalog.LookupMethod(t)
	return ok && m.SupportsNoInterface()
}

// Forward is one forwarded port: the Iran server listens on Listen (TCP and
// UDP) and the Kharej server delivers to 127.0.0.1:Target.
type Forward struct {
	Listen, Target int
}

// ParseForwards reads "443" and "2053=8443" entries.
func ParseForwards(specs []string) ([]Forward, error) {
	var out []Forward
	for _, s := range specs {
		a, b, ok := strings.Cut(strings.TrimSpace(s), "=")
		if !ok {
			b = a
		}
		l, err1 := strconv.Atoi(strings.TrimSpace(a))
		t, err2 := strconv.Atoi(strings.TrimSpace(b))
		if err1 != nil || err2 != nil || l < 1 || l > 65535 || t < 1 || t > 65535 {
			return nil, fmt.Errorf("bad forwarded port %q", s)
		}
		out = append(out, Forward{Listen: l, Target: t})
	}
	return out, nil
}

// Config is one tunnel end.
type Config struct {
	// OnReady runs once the carrier socket is bound or the dialer can start.
	OnReady   func()
	Role      string // "iran" or "kharej"
	Transport string
	// Direct when true reverses who dials the carrier: Iran dials Kharej on
	// RemoteIP:Port instead of Kharej dialing Iran.
	Direct   bool
	Port     int
	LocalIP  string
	RemoteIP string
	Path     hostip.Path // Active underlay pair for multi-IP tunnels.
	Token    string      // the tunnel's 64-hex secret
	Forwards []Forward
	SNI      string
	// UDPBackendIPv6 forwards UDP exclusively to the IPv6 loopback on this end.
	UDPBackendIPv6 bool
	// LocalSocket is the Unix socket path on Iran for Telegram relay streams.
	LocalSocket string
	// ProbeSocket is the Unix socket path for active tunnel echo/RTT probes.
	ProbeSocket string
	// PeerPinPath persists CT4\x03 peer authentication once observed, preventing
	// downgrade to legacy unsealed target headers on subsequent connections.
	PeerPinPath string
	// StrictAuth refuses legacy unsealed handshakes from the start.
	StrictAuth bool
	// SendRealClientIP adds PROXY v2 to public TCP forwards at the backend.
	SendRealClientIP bool
	// RealClientIPEnabled supplies the current policy for new public TCP streams.
	RealClientIPEnabled func() bool
	// StreamTLS secures native TCP and WebSocket carriers before peer authentication.
	StreamTLS bool
	// The dialer pins the listener's TLS identity. The listener loads it from disk.
	StreamPin          string
	StreamIdentityPath string
	// StreamPadding and StreamJitter configure encrypted record padding and timing.
	StreamPadding int
	StreamJitter  time.Duration
	// StreamEdge sets the public TLS hostname and optional port for a WSS reverse proxy.
	StreamEdge     string
	QUICObfuscate  bool
	QUICCongestion string
	FECMode        string
	streamConfig   *tls.Config
	sharedTX       *crypto.FastAEAD
	udpDialKey     []byte
	// RateMbps caps per-direction throughput on this L4 tunnel (0 = unlimited).
	RateMbps int
	// Padding sets max random padding bytes for Stealth/Gaming/UDP-Crypt transports.
	Padding int
	// Profile selects the resource/speed tier: "eco", "turbo", or "hyper".
	// Empty defaults to "eco" (lowest footprint, standard speed).
	Profile     string
	Pool, Conns int
	Logf        func(format string, args ...any)
	// OnDialError receives classified (stage, reason) diagnostics whenever a
	// carrier dial, TLS check, handshake, or authentication attempt fails.
	OnDialError func(stage, reason string)
}

type profileSpec struct {
	pool          int
	maxBurst      int
	conns         int
	pckConns      int
	smuxRecvBuf   int
	smuxStreamBuf int
	kcpWindow     int
	kcpPCKWindow  int
	kcpGameWindow int
	kcpInterval   int
	kcpGameTick   int
	kcpSockBuf    int
	udpQueue      int
	wsBuf         int
	busyPoll      bool
}

func profileTuning(profile string) profileSpec {
	p, _ := catalog.NormalizeProfile(profile)
	switch p {
	case catalog.ProfileHyper:
		return profileSpec{
			pool: 32, maxBurst: 384, conns: 8, pckConns: 4,
			smuxRecvBuf: 48 << 20, smuxStreamBuf: 12 << 20,
			kcpWindow: 8192, kcpPCKWindow: 16384, kcpGameWindow: 2048,
			kcpInterval: 5, kcpGameTick: 3, kcpSockBuf: 16 << 20,
			udpQueue: 512, wsBuf: 128 << 10, busyPoll: true,
		}
	case catalog.ProfileTurbo:
		return profileSpec{
			pool: 16, maxBurst: 192, conns: 4, pckConns: 2,
			smuxRecvBuf: 24 << 20, smuxStreamBuf: 6 << 20,
			kcpWindow: 4096, kcpPCKWindow: 8192, kcpGameWindow: 1024,
			kcpInterval: 10, kcpGameTick: 5, kcpSockBuf: 8 << 20,
			udpQueue: 256, wsBuf: 64 << 10, busyPoll: false,
		}
	default: // ProfileEco
		return profileSpec{
			pool: 8, maxBurst: 64, conns: 2, pckConns: 1,
			smuxRecvBuf: 8 << 20, smuxStreamBuf: 2 << 20,
			kcpWindow: 2048, kcpPCKWindow: 4096, kcpGameWindow: 512,
			kcpInterval: 12, kcpGameTick: 5, kcpSockBuf: 4 << 20,
			udpQueue: 128, wsBuf: 32 << 10, busyPoll: false,
		}
	}
}

func (c *Config) tuning() profileSpec {
	p := profileTuning(c.Profile)
	if c.Transport == catalog.MethodHelios {
		p.udpQueue = 32
	}
	return p
}

func (c *Config) isDialer() bool {
	if c.Direct {
		return c.Role == "iran"
	}
	return c.Role == "kharej"
}

func (c *Config) check() error {
	if !validTransport(c.Transport) {
		return fmt.Errorf("unknown transport %q", c.Transport)
	}
	if c.Role != "iran" && c.Role != "kharej" {
		return errors.New("role must be iran or kharej")
	}
	if c.Path.Local.IsValid() && (c.StreamEdge != "" || !net.ParseIP(c.RemoteIP).Equal(c.Path.Peer.AsSlice()) || !net.ParseIP(c.LocalIP).Equal(c.Path.Local.AsSlice())) {
		return errors.New("multi-IP carrier requires the selected endpoints and is incompatible with a fixed WSS edge")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("port must be 1-65535")
	}
	if c.isDialer() && c.StreamEdge == "" && net.ParseIP(c.RemoteIP) == nil {
		return errors.New("the peer server's IP is required")
	}
	if len(c.Token) < 16 {
		return errors.New("token too short")
	}
	if err := c.prepareStreamTLS(); err != nil {
		return err
	}
	if p, ok := catalog.NormalizeProfile(c.Profile); ok {
		c.Profile = p
	} else {
		c.Profile = catalog.ProfileEco
	}
	prof := c.tuning()
	if c.Pool <= 0 {
		c.Pool = prof.pool
	}
	if c.Conns <= 0 {
		c.Conns = prof.conns
		if c.Transport == "pck" || c.Transport == "udpmux" || c.Transport == catalog.MethodFakeTCP || isDPIUDPTransport(c.Transport) {
			c.Conns = prof.pckConns
		}
	}
	// The FEC packet listener has one shard group for the remote peer.
	// Multiplex all user streams on one KCP carrier so the group cannot
	// combine shards from independent UDP sockets.
	if c.isDialer() && (hasDPIKCPFEC(c.Transport) || c.Transport == catalog.MethodAtlas || c.Transport == catalog.MethodHelios) {
		c.Conns = 1
	}
	// Legacy stream sockets share a directional key, so they must allocate
	// send sequences together. Each ordered stream keeps its own replay window.
	legacyStream := !c.StreamTLS && (c.Transport == "stealth-tcp" || c.Transport == "stealth-ws")
	// Concurrent DPI sockets send to one listener replay window. FEC still
	// needs separate listener groups per peer before sharing these sessions.
	multiDPI := c.Conns > 1 && c.isDialer() && isDPIUDPTransport(c.Transport) && !hasDPIKCPFEC(c.Transport)
	if legacyStream || multiDPI {
		txDir, _ := directionalAEADLabels(c.Transport, c.Role)
		tx, err := crypto.NewFastAEAD(c.Token, txDir)
		if err != nil {
			return err
		}
		c.sharedTX = tx
	}
	// Cache the PBKDF2-derived KCP key for this run across all KCP-keyed
	// dialers so reconnect retries avoid repeating 4096-round SHA-256 PBKDF2.
	switch c.Transport {
	case "udp", "udpmux", "game-kcp", "pck":
		if c.isDialer() {
			c.udpDialKey = deriveKCPKey(c.Token)
		} else {
			c.udpDialKey = nil
		}
	default:
		c.udpDialKey = nil
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	return nil
}

// wsPath is the WebSocket path, from the token, so a probe without it gets a 404.
func wsPath(token string) string {
	sum := sha256.Sum256([]byte("ctunnel-l4-ws|" + token))
	return "/" + hex.EncodeToString(sum[:6])
}

// Handshake:
//
//	client: "CT4\x01" | cnonce[16] (or "CT4\x02" | cnonce[16] | runID[8])
//	server: snonce[16] | HMAC(token, "s" | cnonce | snonce)[:16]
//	client: HMAC(token, "c" | cnonce | snonce)[:16]
const (
	magicV1          = "CT4\x01"
	magicV2          = "CT4\x02"
	nonceLen         = 16
	runIDLen         = 8
	macLen           = 16
	handshakeTimeout = 10 * time.Second
)

var errAuth = errors.New("handshake failed: wrong token or not a C-Tunnel peer")

func mac(token string, tag byte, cnonce, snonce, extra []byte) []byte {
	h := hmac.New(sha256.New, []byte(token))
	h.Write([]byte{tag})
	h.Write(cnonce)
	h.Write(snonce)
	h.Write(extra)
	return h.Sum(nil)[:macLen]
}

func clientHandshake(c net.Conn, token string, runID [runIDLen]byte) error {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	defer c.SetDeadline(time.Time{})
	var zero [runIDLen]byte
	if runID == zero {
		hello := make([]byte, len(magicV1)+nonceLen)
		copy(hello, magicV1)
		cnonce := hello[len(magicV1):]
		if _, err := rand.Read(cnonce); err != nil {
			return err
		}
		if _, err := c.Write(hello); err != nil {
			return err
		}
		reply := make([]byte, nonceLen+macLen)
		if _, err := io.ReadFull(c, reply); err != nil {
			return err
		}
		snonce := reply[:nonceLen]
		if !hmac.Equal(reply[nonceLen:], mac(token, 's', cnonce, snonce, nil)) {
			return errAuth
		}
		_, err := c.Write(mac(token, 'c', cnonce, snonce, nil))
		return err
	}
	hello := make([]byte, len(magicV2)+nonceLen+runIDLen)
	copy(hello, magicV2)
	cnonce := hello[len(magicV2) : len(magicV2)+nonceLen]
	if _, err := rand.Read(cnonce); err != nil {
		return err
	}
	copy(hello[len(magicV2)+nonceLen:], runID[:])
	if _, err := c.Write(hello); err != nil {
		return err
	}
	reply := make([]byte, nonceLen+macLen)
	if _, err := io.ReadFull(c, reply); err != nil {
		return err
	}
	snonce := reply[:nonceLen]
	if !hmac.Equal(reply[nonceLen:], mac(token, 's', cnonce, snonce, runID[:])) {
		return errAuth
	}
	_, err := c.Write(mac(token, 'c', cnonce, snonce, runID[:]))
	return err
}

func serverHandshake(c net.Conn, token string) ([runIDLen]byte, error) {
	var runID [runIDLen]byte
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	defer c.SetDeadline(time.Time{})
	hello := make([]byte, len(magicV1)+nonceLen)
	if _, err := io.ReadFull(c, hello); err != nil {
		return runID, err
	}
	hdr := string(hello[:len(magicV1)])
	var extra []byte
	switch hdr {
	case magicV1:
	case magicV2:
		if _, err := io.ReadFull(c, runID[:]); err != nil {
			return runID, err
		}
		extra = runID[:]
	default:
		return runID, errAuth
	}
	cnonce := hello[len(magicV1):]
	reply := make([]byte, nonceLen+macLen)
	snonce := reply[:nonceLen]
	if _, err := rand.Read(snonce); err != nil {
		return runID, err
	}
	copy(reply[nonceLen:], mac(token, 's', cnonce, snonce, extra))
	if _, err := c.Write(reply); err != nil {
		return runID, err
	}
	answer := make([]byte, macLen)
	if _, err := io.ReadFull(c, answer); err != nil {
		return runID, err
	}
	if !hmac.Equal(answer, mac(token, 'c', cnonce, snonce, extra)) {
		return runID, errAuth
	}
	return runID, nil
}

// Stream kinds:
//
//	kindPing (0): keepalive on an idle pool connection
//	kindTCP  (1): TCP stream to 127.0.0.1:port on Kharej
//	kindUDP  (2): UDP flow to 127.0.0.1:port on Kharej
//	kindEcho (3): 16-byte active tunnel echo probe (verifies data round-trip & RTT)
const (
	kindPing = 0
	kindTCP  = 1
	kindUDP  = 2
	kindEcho = 3
)

func writeHeader(w io.Writer, kind byte, port int) error {
	var h [3]byte
	h[0] = kind
	binary.BigEndian.PutUint16(h[1:], uint16(port))
	_, err := w.Write(h[:])
	return err
}

func readHeader(r io.Reader) (kind byte, port int, err error) {
	var h [3]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	return h[0], int(binary.BigEndian.Uint16(h[1:])), nil
}

var dgramBufs = sync.Pool{New: func() any { b := make([]byte, 65537); return &b }}

// UDP datagrams travel on a stream as [length u16][datagram].
func writeDatagram(w io.Writer, p []byte) error {
	bp := dgramBufs.Get().(*[]byte)
	defer func() {
		if cap(*bp) == 65537 {
			*bp = (*bp)[:65537]
			dgramBufs.Put(bp)
		}
	}()
	buf := *bp
	n := copy(buf[2:], p)
	binary.BigEndian.PutUint16(buf, uint16(n))
	_, err := w.Write(buf[:2+n])
	return err
}

func readDatagram(r io.Reader, buf []byte) ([]byte, error) {
	if _, err := io.ReadFull(r, buf[:2]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(buf))
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

var (
	streamIdle    = 10 * time.Minute
	halfCloseIdle = 30 * time.Second
)

const (
	copyChunk     = 64 << 10
	maxNoProgress = 64
	demoteIdle    = 100 * time.Millisecond
)

func tuneAppTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		_ = tc.SetNoDelay(true)
	}
}

func idleTimeout(halfClosed *atomic.Bool) time.Duration {
	if halfClosed != nil && halfClosed.Load() {
		return halfCloseIdle
	}
	return streamIdle
}

func canShortReadTimeout(c net.Conn) bool {
	// Speculative 100ms read deadlines are only safe on raw OS stream sockets.
	// Calling them on crypto/tls (including streamtls) can permanently poison
	// the TLS reader if a timeout fires mid-record on a slow WAN link.
	switch c.(type) {
	case *net.TCPConn, *net.UnixConn:
		return true
	default:
		return false
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func putCopyBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	if cap(*bp) == copyChunk {
		*bp = (*bp)[:copyChunk]
		copyBufs.Put(bp)
	} else if cap(*bp) == smallCopySize {
		*bp = (*bp)[:smallCopySize]
		smallCopyBufs.Put(bp)
	}
}

const smallCopySize = 8 << 10

var smallCopyBufs = sync.Pool{New: func() any { b := make([]byte, smallCopySize); return &b }}
var copyBufs = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}
var activeLargeCopyBufs atomic.Int64

func pipe(ctx context.Context, a, b net.Conn, ab, ba *atomic.Int64, limAB, limBA *rateLimiter, protected bool) {
	stop := context.AfterFunc(ctx, func() {
		abortCarrier(a)
		abortCarrier(b)
	})
	defer stop()
	var abort sync.Once
	var halfClosed atomic.Bool
	transfer := func(dst, src net.Conn, count *atomic.Int64, limit *rateLimiter) {
		err := copyCountedHalfClose(dst, src, count, limit, protected, &halfClosed)
		if err == nil || !protected {
			err = closeWrite(dst)
		}
		if err != nil && protected {
			abort.Do(func() {
				// Reset the application-side TCP connection before closing
				// the carrier so truncation cannot look like orderly EOF.
				for _, conn := range []net.Conn{a, b} {
					if tcp, ok := conn.(*net.TCPConn); ok {
						_ = tcp.SetLinger(0)
						_ = tcp.Close()
					}
				}
				abortCarrier(a)
				abortCarrier(b)
			})
			return
		}
		halfClosed.Store(true)
		_ = dst.SetReadDeadline(time.Now().Add(halfCloseIdle))
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		transfer(b, a, ab, limAB)
	}()
	transfer(a, b, ba, limBA)
	<-done
	_ = a.Close()
	_ = b.Close()
}

// An unframed smux stream can deliver its receive buffers straight to TCP.
// Keep one stream timer instead of arming a fresh smux timer on every read.
// The reverse pump can still shorten the read deadline on half-close.
type muxTCPWriter struct {
	dst        *net.TCPConn
	count      *atomic.Int64
	idle       *time.Timer
	halfClosed *atomic.Bool
	progress   int
}

func (w *muxTCPWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	w.count.Add(int64(n))
	w.progress += n
	if w.progress >= copyChunk {
		w.progress = 0
		w.idle.Reset(idleTimeout(w.halfClosed))
	}
	return n, err
}

func copyCounted(dst net.Conn, src net.Conn, n *atomic.Int64, lim *rateLimiter, protected bool) error {
	return copyCountedHalfClose(dst, src, n, lim, protected, nil)
}

func copyCountedHalfClose(dst net.Conn, src net.Conn, n *atomic.Int64, lim *rateLimiter, protected bool, halfClosed *atomic.Bool) error {
	if stream, ok := src.(muxStream); ok && !protected && lim == nil {
		if tcp, ok := dst.(*net.TCPConn); ok {
			idle := time.AfterFunc(idleTimeout(halfClosed), func() { _ = stream.SetReadDeadline(time.Now()) })
			defer idle.Stop()
			_, err := stream.s.WriteTo(&muxTCPWriter{dst: tcp, count: n, idle: idle, halfClosed: halfClosed})
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
	var w io.Writer = dst
	// This pump owns its TCP read buffer. Pass it to smux directly and
	// retire it on failure, since an interrupted frame can still be queued.
	stream, muxDst := dst.(muxStream)
	_, tcpSrc := src.(*net.TCPConn)
	directMux := muxDst && tcpSrc
	if directMux {
		w = stream.s
	}
	if _, tcp := dst.(*net.TCPConn); tcp {
		switch src.(type) {
		case *net.TCPConn, *net.UnixConn:
			// TCPConn.ReadFrom can splice a socket through a LimitedReader.
		default:
			// Its generic fallback allocates another buffer for every chunk.
			// A framed source needs userspace reads, so use our pooled buffer.
			w = struct{ io.Writer }{dst}
		}
	}
	// Keep short and idle flows small. Promote on sustained bulk bursts and
	// demote back to 8 KiB when idle or trickling so thousands of keepalive
	// TLS connections do not pin hundreds of MiB of 64 KiB read buffers.
	// Socket-to-socket transfers still use the kernel's ReaderFrom fast path.
	if _, fast := w.(io.ReaderFrom); fast {
		lr := &io.LimitedReader{R: src}
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout(halfClosed)))
			lr.N = copyChunk
			m, err := io.CopyBuffer(w, lr, nil)
			if m > 0 {
				n.Add(m)
				if err == nil || !protected {
					lim.Wait(m)
				}
			}
			if err != nil || m < copyChunk {
				return err
			}
		}
	}
	bp := smallCopyBufs.Get().(*[]byte)
	buf := *bp
	promoted := false
	defer func() {
		if promoted {
			activeLargeCopyBufs.Add(-1)
		}
		putCopyBuf(bp)
	}()

	// A TLS-framed smux stream must still validate each record and FIN.
	// Only change its timer: smux allocates a timer on every blocked Read
	// when a nonzero deadline is set. Keep the half-close deadline intact.
	var idle *time.Timer
	if _, mux := carrierSocket(src).(muxStream); mux {
		idle = time.AfterFunc(idleTimeout(halfClosed), func() { _ = src.SetReadDeadline(time.Now()) })
		defer idle.Stop()
	}
	allowShortTimeout := idle == nil && canShortReadTimeout(src)
	// Only promote buffers on readers that can safely demote via short read
	// timeout; TLS/framed carriers (e.g. streamtls, 16 KiB max frame) stay on
	// 8 KiB buffers so idle connections never pin 64 KiB and mid-record reads
	// are never interrupted by a speculative deadline.
	canPromote := allowShortTimeout
	lastActive := time.Now()
	var burstBytes int64
	var idleProgress int64
	var emptyReads int
	for {
		shortTimeout := false
		if idle == nil {
			realLimit := idleTimeout(halfClosed)
			deadline := lastActive.Add(realLimit)
			if allowShortTimeout && promoted {
				if shortDL := time.Now().Add(demoteIdle); shortDL.Before(deadline) {
					deadline = shortDL
					shortTimeout = true
				}
			}
			_ = src.SetReadDeadline(deadline)
		}
		readStart := time.Now()
		nr, rerr := src.Read(buf)
		readDur := time.Since(readStart)
		if nr == 0 && rerr == nil {
			emptyReads++
			if emptyReads >= maxNoProgress {
				return io.ErrNoProgress
			}
			continue
		}
		emptyReads = 0
		if nr > 0 {
			nw, werr := w.Write(buf[:nr])
			if werr == nil && nw != nr {
				werr = io.ErrShortWrite
			}
			if nw > 0 {
				n.Add(int64(nw))
				lastActive = time.Now()
			}
			if werr != nil {
				if directMux {
					bp = nil
				}
				return werr
			}
			if rerr == nil || !protected {
				lim.Wait(int64(nw))
			}
			if idle != nil {
				idleProgress += int64(nw)
				if idleProgress >= copyChunk {
					idleProgress = 0
					idle.Reset(idleTimeout(halfClosed))
				}
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return nil
			}
			if shortTimeout && isTimeoutErr(rerr) {
				if time.Since(lastActive) >= idleTimeout(halfClosed) {
					return rerr
				}
				putCopyBuf(bp)
				bp = smallCopyBufs.Get().(*[]byte)
				buf = *bp
				promoted = false
				activeLargeCopyBufs.Add(-1)
				burstBytes = 0
				continue
			}
			return rerr
		}
		if !promoted {
			if canPromote && nr >= smallCopySize && readDur <= demoteIdle {
				burstBytes += int64(nr)
				if burstBytes >= copyChunk {
					putCopyBuf(bp)
					bp = copyBufs.Get().(*[]byte)
					buf = *bp
					promoted = true
					activeLargeCopyBufs.Add(1)
				}
			} else {
				burstBytes = 0
			}
		} else if nr < smallCopySize || readDur > demoteIdle {
			putCopyBuf(bp)
			bp = smallCopyBufs.Get().(*[]byte)
			buf = *bp
			promoted = false
			activeLargeCopyBufs.Add(-1)
			burstBytes = 0
		}
	}
}

func closeWrite(c net.Conn) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

type muxStream struct{ s *smux.Stream }

func (m muxStream) Read(p []byte) (int, error) {
	for retried := false; ; retried = true {
		n, err := m.s.Read(p)
		if err != io.ErrClosedPipe {
			return n, err
		}
		if n > 0 {
			return n, nil
		}
		if retried {
			return 0, io.EOF
		}
	}
}

func (m muxStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return m.s.Write(p)
	}
	// smux can return on a deadline or session close while its send loop
	// still holds a queued frame. Only a successful write releases the copy.
	pool := &copyBufs
	if len(p) <= smallCopySize {
		pool = &smallCopyBufs
	}
	buf := pool.Get().(*[]byte)
	var total int
	for len(p) > 0 {
		n := copy(*buf, p)
		written, err := m.s.Write((*buf)[:n])
		total += written
		if err != nil {
			return total, err
		}
		if written != n {
			return total, io.ErrShortWrite
		}
		p = p[n:]
	}
	pool.Put(buf)
	return total, nil
}

func (m muxStream) Close() error                       { return m.s.Close() }
func (m muxStream) LocalAddr() net.Addr                { return m.s.LocalAddr() }
func (m muxStream) RemoteAddr() net.Addr               { return m.s.RemoteAddr() }
func (m muxStream) SetDeadline(t time.Time) error      { return m.s.SetDeadline(t) }
func (m muxStream) SetReadDeadline(t time.Time) error  { return m.s.SetReadDeadline(t) }
func (m muxStream) SetWriteDeadline(t time.Time) error { return m.s.SetWriteDeadline(t) }
