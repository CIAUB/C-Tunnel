package l4

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"syscall"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/faketcp"
)

// DialError records the structured stage and actionable reason of the latest
// carrier dial, TLS, handshake, or authentication failure.
type DialError struct {
	Stage  string
	Reason string
}

// ClassifyError maps a raw transport/TLS/handshake/auth error into a
// structured failure stage and concise human-readable reason.
func ClassifyError(transport string, err error) (stage, reason string) {
	if err == nil {
		return "ok", ""
	}
	msg := strings.ToLower(err.Error())

	switch {
	case errors.Is(err, errAuth), errors.Is(err, ErrDowngradeRefused), errors.Is(err, ErrUnsealedTarget),
		errors.Is(err, faketcp.ErrAuth),
		strings.Contains(msg, "wrong token"), strings.Contains(msg, "authentication failed"),
		strings.Contains(msg, "not a c-tunnel peer"), strings.Contains(msg, "downgrade refused"):
		return "auth", "authentication rejected (wrong token or incompatible peer auth)"

	case strings.Contains(msg, "stream tls settings require"):
		return "control", err.Error()

	case strings.Contains(msg, "fingerprint"), strings.Contains(msg, "pin mismatch"),
		strings.Contains(msg, "certificate"), strings.Contains(msg, "x509"),
		strings.Contains(msg, "tls:"), strings.Contains(msg, "crypto error"),
		strings.Contains(msg, "first record does not look like a tls"),
		strings.Contains(msg, "unsupported version"), strings.Contains(msg, "alpn"),
		strings.Contains(msg, "listener identity"):
		return "tls", "TLS/certificate verification failed: " + err.Error()

	case errors.Is(err, faketcp.ErrBadChecksum), errors.Is(err, faketcp.ErrBadHeader),
		errors.Is(err, faketcp.ErrReplay), errors.Is(err, faketcp.ErrHandshake),
		strings.Contains(msg, "bad handshake"), strings.Contains(msg, "websocket"),
		strings.Contains(msg, "invalid stealth tls record"), strings.Contains(msg, "stealth record"),
		strings.Contains(msg, "unsupported helios version"), strings.Contains(msg, "invalid quic control"),
		strings.Contains(msg, "http/1."), strings.Contains(msg, "malformed"),
		strings.Contains(msg, "not a record"), strings.Contains(msg, "unexpected eof"),
		errors.Is(err, syscall.ECONNRESET), strings.Contains(msg, "connection reset"):
		if errors.Is(err, faketcp.ErrTimeout) {
			return "handshake", "Fake TCP handshake timed out (UDP blocked, wrong token, or peer unreachable)"
		}
		return "handshake", "protocol handshake failed (peer does not speak " + transport + " or rejected upgrade)"

	case errors.Is(err, faketcp.ErrTimeout):
		return "handshake", "Fake TCP 3-way handshake timed out (UDP blocked, wrong token, or peer not listening)"

	case errors.Is(err, context.DeadlineExceeded), strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "timed out"), strings.Contains(msg, "timeout"):
		if isUDPOnlyTransport(transport) {
			return "timeout", "UDP connection timed out (port blocked, wrong token, or peer unreachable)"
		}
		return "timeout", "connection timed out (port filtered, firewall drop, or peer unreachable)"

	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(msg, "connection refused"):
		return "dial", "port refused connection (service not listening or blocked)"

	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		strings.Contains(msg, "no route"), strings.Contains(msg, "unreachable"),
		strings.Contains(msg, "lookup "):
		return "dial", "destination unreachable: " + err.Error()

	case errors.Is(err, context.Canceled):
		return "control", "test canceled"

	case errors.Is(err, net.ErrClosed):
		return "handshake", "peer closed connection before completing handshake"

	default:
		return "handshake", err.Error()
	}
}

func isUDPOnlyTransport(t string) bool {
	return t == "udp" || t == "udpmux" || t == "game-kcp" || t == catalog.MethodQUICDatagram ||
		t == catalog.MethodFakeTCP || isDPIUDPTransport(t)
}

func (c *Config) recordDialError(st *Stats, err error) {
	if err == nil {
		return
	}
	stage, reason := ClassifyError(c.Transport, err)
	if st != nil {
		st.SetDialError(stage, reason)
	}
	if c.OnDialError != nil {
		c.OnDialError(stage, reason)
	}
}

// DialAndAuth executes the real L4 transport dial, TLS/pin verification, framing
// handshake, and mutual CT4 token authentication, returning the authenticated
// connection and carrierMux session (when Mux(cfg.Transport) is true). It is
// used by pkg/conntest to verify endpoints without duplicating transport logic.
func DialAndAuth(ctx context.Context, cfg Config) (net.Conn, *sessionAuth, error) {
	if err := cfg.check(); err != nil {
		return nil, nil, err
	}
	guard := NewPeerGuard(cfg.Token, cfg.StrictAuth || cfg.StreamTLS, "")
	var runID [runIDLen]byte
	_, _ = rand.Read(runID[:])
	conn, auth, err := dialAndHandshake(ctx, &cfg, guard, runID)
	if err != nil {
		return nil, nil, err
	}
	return conn, auth, nil
}
