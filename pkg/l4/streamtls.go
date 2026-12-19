package l4

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"ctunnel/pkg/streamtls"
)

const secureWSPath = "/stream"

func (c *Config) streamOptions() streamtls.Options {
	return streamtls.Options{Padding: c.StreamPadding, Jitter: c.StreamJitter}
}

func (c *Config) prepareStreamTLS() error {
	if c.Transport == "atlas" || c.Transport == "helios" {
		if c.Direct || c.StreamEdge != "" || c.StreamPadding != 0 || c.StreamJitter != 0 || c.FECMode != "" {
			return fmt.Errorf("%s requires Reverse mode without stream customization or FEC", c.Transport)
		}
		c.StreamTLS = true
	}
	if c.Transport == "quic-datagram" {
		c.StreamTLS = true
		if c.StreamEdge != "" || c.StreamPadding != 0 || c.StreamJitter != 0 {
			return errors.New("QUIC uses native TLS and does not accept stream edge, padding, or jitter settings")
		}
		switch c.FECMode {
		case "", "fixed", "adaptive":
		default:
			return errors.New("QUIC FEC mode must be fixed or adaptive")
		}
		switch c.QUICCongestion {
		case "", "reno", "bbr":
		default:
			return errors.New("QUIC congestion control must be reno or bbr")
		}
	} else if c.FECMode == "adaptive" {
		return errors.New("adaptive FEC on the L4 engine requires quic-datagram")
	} else if c.QUICObfuscate || c.QUICCongestion != "" {
		return errors.New("QUIC settings require the quic-datagram transport")
	}
	if !c.StreamTLS {
		if c.StreamPin != "" || c.StreamIdentityPath != "" || c.StreamPadding != 0 || c.StreamJitter != 0 || c.StreamEdge != "" {
			return errors.New("stream TLS settings require stream TLS mode")
		}
		return nil
	}
	switch c.Transport {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "stealth-tcp", "stealth-ws", "quic-datagram", "atlas", "helios":
	default:
		return fmt.Errorf("stream TLS does not support transport %q", c.Transport)
	}
	if c.StreamEdge != "" && (!tlsTransport(c.Transport) || !ValidStreamEdge(c.StreamEdge)) {
		return errors.New("stream TLS edge requires wss or wssmux and a valid DNS hostname with optional port")
	}
	if err := c.streamOptions().Validate(); err != nil {
		return err
	}
	var err error
	if c.isDialer() {
		c.streamConfig, err = streamtls.ClientConfig(c.StreamPin)
	} else {
		c.streamConfig, err = streamtls.ServerConfig(c.StreamIdentityPath)
	}
	if err != nil {
		return fmt.Errorf("stream TLS configuration: %w", err)
	}
	return nil
}

// ValidStreamEdge reports whether endpoint is a DNS hostname with an optional
// numeric TCP port. It excludes IP literals, URLs, user information and paths.
func ValidStreamEdge(endpoint string) bool {
	host := endpoint
	if strings.Contains(endpoint, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(endpoint)
		if err != nil || strings.HasPrefix(endpoint, "[") {
			return false
		}
		for _, c := range port {
			if c < '0' || c > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func (c *Config) websocketPath() string {
	if c.StreamTLS {
		return secureWSPath
	}
	return wsPath(c.Token)
}

func (c *Config) wrapStreamTLS(ctx context.Context, conn net.Conn, server bool) (net.Conn, error) {
	if !c.StreamTLS || c.Transport == "quic-datagram" {
		return conn, nil
	}
	switch c.Transport {
	case "ws", "wsmux", "wss", "wssmux", "stealth-ws":
		return streamtls.WrapWebSocket(ctx, conn, c.streamConfig, server, c.Token, "l4/"+c.Transport, c.streamOptions())
	default:
		return streamtls.Wrap(ctx, conn, c.streamConfig, server, c.streamOptions())
	}
}

func (c *Config) acceptCarrier(ctx context.Context, raw net.Conn, guard *PeerGuard) (net.Conn, [runIDLen]byte, *sessionAuth, error) {
	if !c.Path.Accepts(raw.RemoteAddr()) {
		return raw, [runIDLen]byte{}, nil, errAuth
	}
	tuneCarrierTCP(raw)
	if c.tuning().busyPoll {
		applyBusyPoll(raw)
	}
	stop := context.AfterFunc(ctx, func() { abortCarrier(raw) })
	defer stop()
	if qc, ok := raw.(*quicControlConn); ok {
		controlCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		err := qc.acceptControl(controlCtx)
		cancel()
		if err != nil {
			return raw, [runIDLen]byte{}, nil, err
		}
	}
	conn, err := c.wrapStreamTLS(ctx, raw, true)
	if err != nil {
		return raw, [runIDLen]byte{}, nil, err
	}
	runID, auth, err := serverHandshakeAuth(conn, c.Token, c.authTransport(), guard, c.StreamTLS || c.realClientIP())
	if err == nil {
		err = ctx.Err()
	}
	return conn, runID, auth, err
}

// smux closes and discards unread buffers once both sides send a smux FIN.
// Secure TCP streams signal EOF inside the stream before closing smux.
func (c *Config) frameMuxTCP(conn net.Conn, kind byte) net.Conn {
	if c.StreamTLS && c.Transport != "quic-datagram" && c.Transport != "atlas" && (kind == kindTCP || kind == kindTCP4 || kind == kindTCP6 || kind == kindPublicRaw) && Mux(c.Transport) {
		return streamtls.Frame(conn)
	}
	return conn
}

// Cancel the underlying transport without waiting for a graceful FIN.
func abortCarrier(conn net.Conn) {
	raw := carrierSocket(conn)
	if c, ok := raw.(interface{ abort() }); ok {
		c.abort()
		return
	}
	_ = raw.Close()
}

func carrierSocket(conn net.Conn) net.Conn {
	for {
		switch c := conn.(type) {
		case interface{ UnderlyingConn() net.Conn }:
			conn = c.UnderlyingConn()
		case interface{ NetConn() net.Conn }:
			conn = c.NetConn()
		default:
			return conn
		}
	}
}
