package l4

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"github.com/nfltr/quic-go"
)

const (
	quicALPN          = "ctunnel-quic-datagram/1"
	quicFECALPN       = "ctunnel-quic-datagram-fec/1"
	quicInitialPacket = 1200
	quicControlStream = 0
)

func quicTLSConfig(cfg *Config) (*tls.Config, error) {
	if cfg.streamConfig == nil {
		return nil, errors.New("QUIC requires a configured TLS identity or pin")
	}
	tlsConfig := cfg.streamConfig.Clone()
	tlsConfig.MinVersion = tls.VersionTLS13
	protocol := quicALPN
	if cfg.FECMode == "adaptive" {
		protocol = quicFECALPN
	}
	tlsConfig.NextProtos = []string{protocol}
	return tlsConfig, nil
}

func quicConfig(cfg *Config) *quic.Config {
	config := &quic.Config{
		HandshakeIdleTimeout:  handshakeTimeout / 2,
		MaxIdleTimeout:        idleRead,
		KeepAlivePeriod:       pingInterval,
		EnableDatagrams:       true,
		MaxIncomingUniStreams: -1,
		// Start at the QUIC minimum even when DPLPMTUD can grow packets
		// later, so the first flight also fits an IPv6 minimum-MTU path.
		InitialPacketSize: quicInitialPacket,
	}
	if cfg.QUICCongestion == "bbr" {
		config.CongestionControl = quic.CongestionControlBBR
	}
	if cfg.QUICObfuscate {
		config.MaxPacketSize = quicInitialPacket
		config.DisablePathMTUDiscovery = true
	}
	return config
}

type quicListener struct {
	*quic.Listener
	closeTransport func()
}

type quicHandshakeReleaseKey struct{}

func listenQUIC(cfg *Config, addr string) (listener, error) {
	tlsConfig, err := quicTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	transport, cleanup, err := newQUICTransport(udp, cfg, false)
	if err != nil {
		return nil, err
	}

	var pending admission
	transport.ConnContext = func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
		ip := info.RemoteAddr.String()
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		if !pending.take(ip) {
			return nil, errors.New("too many pending QUIC handshakes")
		}
		release := sync.OnceFunc(func() { pending.release(ip) })
		stop := context.AfterFunc(ctx, release)
		return context.WithValue(ctx, quicHandshakeReleaseKey{}, func() {
			stop()
			release()
		}), nil
	}
	ln, err := transport.Listen(tlsConfig, quicConfig(cfg))
	if err != nil {
		cleanup()
		return nil, err
	}
	return &quicListener{Listener: ln, closeTransport: cleanup}, nil
}

func (l *quicListener) Accept() (net.Conn, error) {
	peer, err := l.Listener.Accept(context.Background())
	if err != nil {
		return nil, err
	}
	if release, ok := peer.Context().Value(quicHandshakeReleaseKey{}).(func()); ok {
		release()
	}
	return &quicControlConn{quicStreamConn: quicStreamConn{peer: peer}}, nil
}

func (l *quicListener) Close() error {
	l.closeTransport()
	return nil
}

func dialQUIC(ctx context.Context, cfg *Config, addr string) (net.Conn, error) {
	tlsConfig, err := quicTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	remote, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	network := "udp6"
	if remote.IP.To4() != nil {
		network = "udp4"
	}
	udp, err := net.ListenUDP(network, cfg.Path.UDPSource(0))
	if err != nil {
		return nil, err
	}
	transport, cleanup, err := newQUICTransport(udp, cfg, true)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	peer, err := transport.Dial(ctx, remote, tlsConfig, quicConfig(cfg))
	if err != nil {
		cleanup()
		return nil, err
	}
	stopCleanup := context.AfterFunc(peer.Context(), cleanup)
	stream, err := peer.OpenStreamSync(ctx)
	if err != nil {
		stopCleanup()
		_ = peer.CloseWithError(0, "")
		cleanup()
		return nil, err
	}
	return &quicControlConn{
		quicStreamConn: quicStreamConn{Stream: stream, peer: peer},
		closeTransport: cleanup,
	}, nil
}

func newQUICTransport(udp *net.UDPConn, cfg *Config, dialer bool) (*quic.Transport, func(), error) {
	var packet net.PacketConn = udp
	if cfg.QUICObfuscate {
		wrapped, err := newQUICPacketConn(udp, cfg.Token, dialer)
		if err != nil {
			_ = udp.Close()
			return nil, nil, err
		}
		packet = wrapped
	}
	transport := &quic.Transport{Conn: packet}
	return transport, sync.OnceFunc(func() {
		_ = transport.Close()
		_ = packet.Close()
	}), nil
}

// quicControlConn owns the QUIC connection. On the listener, the application
// must admit the peer and call acceptControl before using stream I/O.
type quicControlConn struct {
	quicStreamConn
	closeTransport func()
}

func (c *quicControlConn) acceptControl(ctx context.Context) error {
	stream, err := c.peer.AcceptStream(ctx)
	if err != nil {
		return err
	}
	if stream.StreamID() != quicControlStream {
		return errors.New("invalid QUIC control stream")
	}
	c.Stream = stream
	return nil
}

func (c *quicControlConn) Close() error {
	err := c.peer.CloseWithError(0, "")
	if c.closeTransport != nil {
		c.closeTransport()
	}
	return err
}

type quicStreamConn struct {
	*quic.Stream
	peer *quic.Conn
}

func newQUICStreamConn(stream *quic.Stream, peer *quic.Conn) *quicStreamConn {
	return &quicStreamConn{Stream: stream, peer: peer}
}

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.peer.LocalAddr() }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.peer.RemoteAddr() }
func (c *quicStreamConn) CloseWrite() error    { return c.Stream.Close() }
func (c *quicStreamConn) Close() error {
	err := c.CloseWrite()
	c.CancelRead(0)
	return err
}
