package conntest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/speedtest"
	"ctunnel/pkg/streamtls"
)

// VerifySpec describes a strict end-to-end protocol verification run against
// an endpoint. A positive result requires a real transport dial,
// TLS/pin check (when enabled/required), framing handshake, mutual token
// authentication, and exact byte-for-byte echo of cryptographic random nonces.
type VerifySpec struct {
	Method       string        `json:"method"`
	Host         string        `json:"host"`
	Port         int           `json:"port"`
	Token        string        `json:"token"`
	SNI          string        `json:"sni,omitempty"`
	StreamTLS    bool          `json:"stream_tls,omitempty"`
	StreamPin    string        `json:"stream_pin,omitempty"`
	StreamEdge   string        `json:"stream_edge,omitempty"`
	Padding      int           `json:"padding,omitempty"`
	Timeout      time.Duration `json:"timeout,omitempty"`
	EchoCount    int           `json:"echo_count,omitempty"`
	EchoBytes    int           `json:"echo_bytes,omitempty"`
	EchoAddr     string        `json:"echo_addr,omitempty"`     // Optional Iran-side forwarded port for true end-to-end round-trip verification
	EchoUDPAddr  string        `json:"echo_udp_addr,omitempty"` // Optional Iran-side forwarded UDP port for datagram echo verification
	MeasureSpeed bool          `json:"measure_speed,omitempty"` // Run bidirectional speed test after echo passes
	Direct       bool          `json:"direct,omitempty"`        // Use Direct mode (dialer listens on Iran or dials Kharej)
}

// VerifyResult carries the unambiguous verdict and actionable failure stage.
// Connected and OK are true ONLY after a genuine protocol handshake AND exact
// verified bidirectional payload round-trip.
type VerifyResult struct {
	OK             bool    `json:"ok"`
	Connected      bool    `json:"connected"`
	Method         string  `json:"method"`
	Stage          string  `json:"stage"` // ok, control, dial, tls, handshake, auth, roundtrip, timeout, mismatch
	Reason         string  `json:"reason,omitempty"`
	RTTms          float64 `json:"rtt_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	UpMbps         float64 `json:"up_mbps,omitempty"`
	DownMbps       float64 `json:"down_mbps,omitempty"`
	ThroughputMbps float64 `json:"throughput_mbps,omitempty"`
	BytesVerified  int64   `json:"bytes_verified"`
	EchoOK         int     `json:"echo_ok"`
	EchoTotal      int     `json:"echo_total"`
	UDPVerified    bool    `json:"udp_verified,omitempty"`
}

func defaultVerifyTimeout(method string) time.Duration {
	switch method {
	case catalog.MethodFakeTCP, "udp", "udpmux", "game-kcp", "game-udp", "game-fec", "game-dup", catalog.MethodQUICDatagram:
		return 6 * time.Second
	case catalog.MethodAtlas, catalog.MethodHelios, "wss", "wssmux":
		return 8 * time.Second
	default:
		return 6 * time.Second
	}
}

func normalizeVerifySpec(spec VerifySpec) (VerifySpec, catalog.MethodSpec, error) {
	m, ok := catalog.LookupMethod(spec.Method)
	if !ok {
		return spec, m, fmt.Errorf("unknown method %q", spec.Method)
	}
	spec.Method = m.Name
	spec.Host = strings.TrimSpace(spec.Host)
	if !ValidHost(spec.Host) {
		return spec, m, fmt.Errorf("invalid target host %q", spec.Host)
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return spec, m, fmt.Errorf("invalid port %d", spec.Port)
	}
	if len(spec.Token) < 16 {
		return spec, m, errors.New("token must be at least 16 characters")
	}
	if m.RequiresPinnedTLS() {
		spec.StreamTLS = true
	}
	if spec.Timeout <= 0 {
		spec.Timeout = defaultVerifyTimeout(spec.Method)
	}
	if spec.EchoCount <= 0 {
		spec.EchoCount = 5
	}
	if spec.EchoBytes <= 0 {
		spec.EchoBytes = 256
	}
	return spec, m, nil
}

// VerifyEndpoint tests a live endpoint directly using the real transport, TLS/pin
// verification, framing handshake, mutual CT4 token authentication, and (when
// EchoAddr/EchoUDPAddr is provided) exact byte-for-byte random-nonce echo over
// the real tunnel data path.
//
// Crucially, this function NEVER reports OK/Connected from a shallow TCP dial,
// ICMP ping, or handshake/auth-only check without a verified payload round-trip.
func VerifyEndpoint(parent context.Context, raw VerifySpec) VerifyResult {
	res := VerifyResult{Method: raw.Method}
	spec, m, err := normalizeVerifySpec(raw)
	if err != nil {
		res.Stage, res.Reason = "control", sanitizeDiag(err.Error(), 240)
		return res
	}
	res.Method = spec.Method
	res.EchoTotal = spec.EchoCount

	ctx, cancel := context.WithTimeout(parent, spec.Timeout)
	defer cancel()

	// Step 1-4: real transport dial -> TLS/pin check -> protocol handshake -> mutual auth.
	if spec.StreamTLS && !streamtls.ValidPin(spec.StreamPin) {
		res.Stage, res.Reason = "tls", "missing or invalid SHA-256 TLS fingerprint pin for "+spec.Method
		return res
	}
	cfg := l4.Config{
		Role:       "kharej",
		Transport:  spec.Method,
		Direct:     spec.Direct,
		Port:       spec.Port,
		RemoteIP:   spec.Host,
		Token:      spec.Token,
		SNI:        spec.SNI,
		StreamTLS:  spec.StreamTLS,
		StreamPin:  spec.StreamPin,
		StreamEdge: spec.StreamEdge,
		Padding:    spec.Padding,
		Profile:    catalog.ProfileEco,
	}
	// If EchoAddr is specified, spin up a real dialer session against the Iran
	// listener and drive real random-nonce echoes through EchoAddr (the Iran
	// forwarded port) so packets cross the genuine bidirectional data path.
	if spec.EchoAddr != "" {
		return verifyThroughForward(ctx, cfg, spec, m)
	}

	// Direct single-endpoint dial+TLS+handshake+auth check.
	// Without an echo path on the remote peer, handshake/auth success can prove
	// the endpoint rejects impostors — NOT that application payload survives
	// end-to-end. Report stage="roundtrip" with connected=false unless echoed!
	if !l4.Mux(spec.Method) && !m.L4() && !m.SupportsNoInterface() {
		res.Stage, res.Reason = "control", "direct endpoint verification requires an L4, FakeTCP, QUIC, Stealth, or Gaming transport"
		return res
	}
	conn, _, err := l4.DialAndAuth(ctx, cfg)
	if err != nil {
		res.Stage, res.Reason = l4.ClassifyError(spec.Method, err)
		return res
	}
	_ = conn.Close()
	res.Stage = "roundtrip"
	res.Reason = "transport handshake and authentication succeeded, but no bidirectional payload echo path was configured to verify end-to-end traffic"
	return res
}

func verifyThroughForward(ctx context.Context, cfg l4.Config, spec VerifySpec, m catalog.MethodSpec) VerifyResult {
	res := VerifyResult{Method: spec.Method, EchoTotal: spec.EchoCount}

	var (
		errMu     sync.Mutex
		lastStage string
		lastWhy   string
		fatalErr  = make(chan struct{}, 1)
	)
	cfg.OnDialError = func(stage, reason string) {
		errMu.Lock()
		if lastStage == "" || stage != "timeout" {
			lastStage, lastWhy = stage, reason
		}
		errMu.Unlock()
		if stage == "dial" || stage == "tls" || stage == "auth" {
			select {
			case fatalErr <- struct{}{}:
			default:
			}
		}
	}
	getErr := func() (string, string) {
		errMu.Lock()
		defer errMu.Unlock()
		return lastStage, lastWhy
	}

	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	runDone := make(chan error, 1)
	runExited := false
	st := &l4.Stats{}
	go func() {
		runDone <- l4.Run(runCtx, cfg, st)
	}()
	defer func() {
		stopRun()
		if runExited {
			return
		}
		select {
		case <-runDone:
		case <-time.After(3 * time.Second):
		}
	}()

	// Wait for the real transport handshake + mutual auth to establish a link.
	waitDeadline := time.Now().Add(min(spec.Timeout, 4*time.Second))
	for st.Links.Load() == 0 && time.Now().Before(waitDeadline) && ctx.Err() == nil {
		select {
		case <-fatalErr:
			if st.Links.Load() == 0 {
				stage, why := getErr()
				res.Stage, res.Reason = stage, why
				return res
			}
		case err := <-runDone:
			runExited = true
			if err != nil {
				res.Stage, res.Reason = l4.ClassifyError(spec.Method, err)
			} else if stage, why := getErr(); stage != "" {
				res.Stage, res.Reason = stage, why
			} else {
				res.Stage, res.Reason = "timeout", "tunnel handshake did not complete before timeout"
			}
			return res
		case <-time.After(25 * time.Millisecond):
		}
	}
	if st.Links.Load() == 0 {
		if stage, why := getErr(); stage != "" {
			res.Stage, res.Reason = stage, why
		} else {
			res.Stage, res.Reason = "timeout", "tunnel handshake did not complete before timeout"
		}
		return res
	}

	// Perform genuine byte-for-byte random-nonce echo verification over the real tunnel.
	rtts, verified, mismatched, echoErr := runStreamEchoVerify(ctx, spec.EchoAddr, spec.EchoCount, spec.EchoBytes)
	res.EchoOK = len(rtts)
	res.BytesVerified += verified
	res.RTTms, res.JitterMs = stats(rtts)
	if mismatched {
		res.Stage, res.Reason = "mismatch", "echoed payload did not match random challenge bytes (data corruption or spoofing)"
		return res
	}
	if echoErr != nil || len(rtts) == 0 {
		res.Stage = "roundtrip"
		if echoErr != nil {
			res.Reason = "payload round-trip failed: " + sanitizeDiag(echoErr.Error(), 200)
		} else {
			res.Reason = "tunnel established but 0 echo payloads returned"
		}
		return res
	}
	if len(rtts) < spec.EchoCount {
		res.Stage = "roundtrip"
		res.Reason = fmt.Sprintf("incomplete round-trip: %d/%d random echo challenges verified", len(rtts), spec.EchoCount)
		return res
	}

	// Optional UDP datagram echo verification (for Atlas, QUIC-Datagram, FakeTCP, Gaming, etc.).
	if spec.EchoUDPAddr != "" {
		uRTTs, uBytes, uMismatch, uErr := runUDPEchoVerify(ctx, spec.EchoUDPAddr, spec.EchoCount, min(spec.EchoBytes, 512))
		res.BytesVerified += uBytes
		if uMismatch {
			res.Stage, res.Reason = "mismatch", "UDP datagram echo payload came back corrupted"
			return res
		}
		if uErr != nil || len(uRTTs) < spec.EchoCount {
			res.Stage = "roundtrip"
			res.Reason = fmt.Sprintf("UDP datagram echo failed (%d/%d verified)", len(uRTTs), spec.EchoCount)
			return res
		}
		res.UDPVerified = true
	}

	if spec.MeasureSpeed {
		d, u, sErr := speedtest.MeasureSpeed4Streams(ctx, spec.EchoAddr, 200*time.Millisecond, 600*time.Millisecond)
		res.DownMbps, res.UpMbps = d, u
		res.ThroughputMbps = d + u
		if sErr != nil || d <= 0 || u <= 0 {
			res.Stage = "roundtrip"
			if sErr != nil {
				res.Reason = "echo passed but throughput verification failed: " + sanitizeDiag(sErr.Error(), 180)
			} else {
				res.Reason = "echo passed but one throughput direction carried no verified bytes"
			}
			return res
		}
	}

	if res.BytesVerified <= 0 {
		res.Stage, res.Reason = "roundtrip", "no verified payload bytes returned"
		return res
	}
	// Guarantee strictly positive RTT reporting for valid loopback round-trips when sub-microsecond.
	if res.RTTms <= 0 {
		res.RTTms = 0.01
	}
	_ = m
	res.OK = true
	res.Connected = true
	res.Stage = "ok"
	return res
}

func runStreamEchoVerify(ctx context.Context, addr string, count, payloadLen int) (rtts []float64, bytesVerified int64, mismatched bool, err error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, false, err
	}
	defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, "CT-ECHO/01\n"); err != nil {
		return nil, 0, false, err
	}
	msg := make([]byte, payloadLen)
	reply := make([]byte, payloadLen)
	for i := 0; i < count && ctx.Err() == nil; i++ {
		if _, err := rand.Read(msg); err != nil {
			return rtts, bytesVerified, mismatched, err
		}
		t0 := time.Now()
		_ = c.SetDeadline(t0.Add(2 * time.Second))
		if _, err := c.Write(msg); err != nil {
			return rtts, bytesVerified, mismatched, err
		}
		n, rErr := io.ReadFull(c, reply)
		if rErr != nil {
			return rtts, bytesVerified, mismatched, rErr
		}
		if n != len(msg) || !bytes.Equal(reply, msg) {
			return rtts, bytesVerified, true, errors.New("echo payload mismatch")
		}
		rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
		bytesVerified += int64(n)
	}
	if ctx.Err() != nil && len(rtts) < count {
		return rtts, bytesVerified, mismatched, ctx.Err()
	}
	return rtts, bytesVerified, false, nil
}

func runUDPEchoVerify(ctx context.Context, addr string, count, payloadLen int) (rtts []float64, bytesVerified int64, mismatched bool, err error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, 0, false, err
	}
	defer c.Close()
	msg := make([]byte, payloadLen)
	reply := make([]byte, payloadLen+64)
	for i := 0; i < count && ctx.Err() == nil; i++ {
		if _, err := rand.Read(msg); err != nil {
			return rtts, bytesVerified, mismatched, err
		}
		t0 := time.Now()
		_ = c.SetDeadline(t0.Add(1500 * time.Millisecond))
		if _, err := c.Write(msg); err != nil {
			return rtts, bytesVerified, mismatched, err
		}
		n, rErr := c.Read(reply)
		if rErr != nil {
			return rtts, bytesVerified, mismatched, rErr
		}
		if n != len(msg) || !bytes.Equal(reply[:n], msg) {
			return rtts, bytesVerified, true, errors.New("UDP echo payload mismatch")
		}
		rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
		bytesVerified += int64(n)
	}
	if ctx.Err() != nil && len(rtts) < count {
		return rtts, bytesVerified, mismatched, ctx.Err()
	}
	return rtts, bytesVerified, false, nil
}

// VerifyServer runs an ephemeral Iran-side L4 listener forwarding both TCP and UDP
// echo traffic to a local echo backend, for clean leak-free loopback/E2E testing.
type VerifyServer struct {
	Host     string
	Port     int
	EchoAddr string
	UDPAddr  string
	Pin      string
	cancel   context.CancelFunc
	done     chan struct{}
	stopTCP  func()
	udpEcho  *net.UDPConn
}

// Close tears down the VerifyServer and waits for all goroutines to exit.
func (vs *VerifyServer) Close() {
	if vs == nil {
		return
	}
	vs.cancel()
	if vs.stopTCP != nil {
		vs.stopTCP()
	}
	if vs.udpEcho != nil {
		_ = vs.udpEcho.Close()
	}
	<-vs.done
}

// StartVerifyServer binds an ephemeral L4 listener for method on host with a
// matching local TCP+UDP echo/speed backend and returns the server metadata.
func StartVerifyServer(parent context.Context, host, method, token, identityPath string) (*VerifyServer, error) {
	m, ok := catalog.LookupMethod(method)
	if !ok {
		return nil, fmt.Errorf("unknown method %q", method)
	}
	ln, udpEcho, err := listenTestTarget(true)
	if err != nil {
		return nil, err
	}
	_, stopTCP := speedtest.ServeListener(ln)
	targetPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		var b [4096]byte
		for {
			n, from, err := udpEcho.ReadFromUDP(b[:])
			if err != nil {
				return
			}
			if from.IP.IsLoopback() {
				_, _ = udpEcho.WriteToUDP(b[:n], from)
			}
		}
	}()

	fwdTCP, err := freeForwardPort()
	if err != nil {
		stopTCP()
		_ = udpEcho.Close()
		return nil, err
	}
	tunPort := FreeL4Port()
	ctx, cancel := context.WithCancel(parent)
	cfg := l4.Config{
		Role:      "iran",
		Transport: m.Name,
		Port:      tunPort,
		Token:     token,
		Profile:   catalog.ProfileEco,
		Forwards:  []l4.Forward{{Listen: fwdTCP, Target: targetPort}},
	}
	var pin string
	if m.RequiresPinnedTLS() {
		pin, err = streamtls.EnsureIdentity(identityPath)
		if err != nil {
			cancel()
			stopTCP()
			_ = udpEcho.Close()
			return nil, err
		}
		cfg.StreamTLS = true
		cfg.StreamIdentityPath = identityPath
	}

	ready := make(chan struct{})
	cfg.OnReady = func() { close(ready) }
	done := make(chan struct{})
	errc := make(chan error, 1)
	go func() {
		defer close(done)
		errc <- l4.Run(ctx, cfg, &l4.Stats{})
	}()

	select {
	case err := <-errc:
		cancel()
		stopTCP()
		_ = udpEcho.Close()
		if err == nil {
			err = errors.New("verify server exited immediately")
		}
		return nil, err
	case <-ready:
	case <-time.After(3 * time.Second):
		cancel()
		stopTCP()
		_ = udpEcho.Close()
		<-done
		return nil, errors.New("verify server startup timeout")
	}

	return &VerifyServer{
		Host:     host,
		Port:     tunPort,
		EchoAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdTCP)),
		UDPAddr:  net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdTCP)),
		Pin:      pin,
		cancel:   cancel,
		done:     done,
		stopTCP:  stopTCP,
		udpEcho:  udpEcho,
	}, nil
}
