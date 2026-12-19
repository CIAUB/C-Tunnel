package l4

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ctunnel/pkg/streamtls"
)

func TestProtectedPipeResetsTCPOnMissingFIN(t *testing.T) {
	app, local := tcpPair(t)
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	protected := streamtls.Frame(raw)
	var up, down atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipe(t.Context(), local, protected, &up, &down, nil, nil, true)
	}()
	// The carrier disappears without sending the protected end-of-stream marker.
	_ = peer.Close()
	_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := app.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("application saw %v, want a TCP reset after protected truncation", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("truncated relay did not stop")
	}
}

func TestStreamTLSForwardingAndHalfClose(t *testing.T) {
	for _, transport := range []string{"tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "stealth-tcp", "stealth-ws", "helios"} {
		for _, direct := range []bool{false, true} {
			if transport == "helios" && direct {
				continue
			}
			mode := "reverse"
			if direct {
				mode = "direct"
			}
			t.Run(transport+"/"+mode, func(t *testing.T) {
				fwd := startSecureTunnel(t, transport, direct, false, halfCloseBackend(t))
				conn, err := net.DialTimeout("tcp", loopbackAddress(fwd), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				payload := bytes.Repeat([]byte("encapsulated tunnel payload"), 4096)
				if _, err := conn.Write(payload); err != nil {
					t.Fatal(err)
				}
				if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				reply, err := io.ReadAll(conn)
				if err != nil || !bytes.Equal(reply, payload) {
					t.Fatalf("after sending FIN, received %d of %d bytes: %v", len(reply), len(payload), err)
				}
			})
		}
	}
}

func TestStreamTLSForwardsDatagrams(t *testing.T) {
	for _, transport := range []string{"tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "helios"} {
		t.Run(transport, func(t *testing.T) {
			udpTrip(t, startSecureTunnel(t, transport, false, false, services(t)))
		})
	}
}

func TestStreamTLSWrongPinCarriesNothing(t *testing.T) {
	for _, transport := range []string{"wss", "atlas", "helios"} {
		t.Run(transport, func(t *testing.T) {
			fwd := startSecureTunnel(t, transport, false, true, services(t))
			conn, err := net.DialTimeout("tcp", loopbackAddress(fwd), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			_, _ = conn.Write([]byte("request"))
			_ = conn.(*net.TCPConn).CloseWrite()
			reply, _ := io.ReadAll(conn)
			if len(reply) != 0 {
				t.Fatalf("wrong certificate pin carried data: %q", reply)
			}
		})
	}
}

func TestStreamTLSRefusesLegacyCarrier(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(strconv.FormatBool(direct), func(t *testing.T) {
			port := freePort(t)
			identity, pin := testStreamIdentity(t)
			role := "iran"
			if direct {
				role = "kharej"
			}
			runTestTunnelEnd(t, Config{
				Role: role, Transport: "tcp", Direct: direct, Port: port, Token: testToken,
				StreamTLS: true, StreamIdentityPath: identity,
			}, "listening")
			conn, err := net.Dial("tcp", loopbackAddress(port))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := clientHandshake(conn, testToken, [runIDLen]byte{}); err == nil {
				t.Fatal("secure listener accepted a plaintext CT4 handshake")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			raw, err := net.Dial("tcp", loopbackAddress(port))
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			tlsCfg, err := streamtls.ClientConfig(pin)
			if err != nil {
				t.Fatal(err)
			}
			protected, err := streamtls.Wrap(ctx, raw, tlsCfg, false, streamtls.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer protected.Close()
			if err := clientHandshake(protected, testToken, [runIDLen]byte{}); err == nil {
				t.Fatal("secure listener accepted legacy CT4 inside TLS")
			}
		})
	}
}

func TestStreamTLSDialerDoesNotRetryLegacy(t *testing.T) {
	for _, attempt := range []struct {
		name     string
		fallback int32
		useGuard bool
	}{
		{name: "legacy-preferred", fallback: 1, useGuard: true},
		{name: "no-guard"},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			identity, pin := testStreamIdentity(t)
			tlsCfg, err := streamtls.ServerConfig(identity)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			serverResult := make(chan error, 1)
			go func() {
				for _, expected := range []string{magicV4, magicV3} {
					raw, err := listener.Accept()
					if err != nil {
						serverResult <- err
						return
					}
					conn, err := streamtls.Wrap(ctx, raw, tlsCfg, true, streamtls.Options{})
					if err != nil {
						raw.Close()
						serverResult <- err
						return
					}
					var magic [4]byte
					_, err = io.ReadFull(conn, magic[:])
					conn.Close()
					if err != nil {
						serverResult <- err
						return
					}
					if string(magic[:]) != expected {
						t.Errorf("dialer sent %q, want authenticated %q", magic, expected)
					}
				}
				serverResult <- nil
			}()
			cfg := Config{
				Role: "kharej", Transport: "tcp", Port: listener.Addr().(*net.TCPAddr).Port,
				RemoteIP: "127.0.0.1", Token: testToken, StreamTLS: true, StreamPin: pin,
			}
			if err := cfg.check(); err != nil {
				t.Fatal(err)
			}
			var guard *PeerGuard
			if attempt.useGuard {
				guard = NewPeerGuard(testToken, false, "")
				guard.fallback.Store(attempt.fallback)
			}
			conn, _, err := dialAndHandshake(ctx, &cfg, guard, [runIDLen]byte{1})
			if err == nil {
				conn.Close()
				t.Fatal("incomplete CT4v3 authentication succeeded")
			}
			if err := <-serverResult; err != nil {
				t.Fatal(err)
			}
			if err := listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if extra, err := listener.Accept(); err == nil {
				extra.Close()
				t.Fatal("secure dialer retried with a legacy carrier")
			}
		})
	}
}

func TestStreamTLSEdge(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("test uses Linux system root overrides")
	}
	const childEndpoint = "CTUNNEL_TEST_STREAM_EDGE"
	if edge := os.Getenv(childEndpoint); edge != "" {
		// Use the real dial/handshake deadlines. A shorter outer deadline also
		// charged the child for loading its certificate roots on a busy runner.
		ctx := t.Context()
		cfg := Config{
			Role: "kharej", Transport: "wss", Port: 1, RemoteIP: "192.0.2.1",
			Token: testToken, StreamTLS: true, StreamEdge: edge, StreamPin: os.Getenv("CTUNNEL_TEST_STREAM_PIN"),
		}
		if err := cfg.check(); err != nil {
			t.Fatal(err)
		}
		conn, auth, err := dialAndHandshake(ctx, &cfg, nil, [runIDLen]byte{})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if auth == nil {
			t.Fatal("protected origin did not authenticate CT4v3")
		}
		return
	}

	cert, err := selfSignedCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(t.TempDir(), "edge.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := os.WriteFile(certPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	originPort := freePort(t)
	origin := &url.URL{Scheme: "http", Host: loopbackAddress(originPort)}
	proxy := httputil.NewSingleHostReverseProxy(origin)
	upgrades := make(chan *http.Request, 4)
	prefixes := make(chan []byte, 4)
	dialer := new(net.Dialer)
	proxy.Transport = &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &edgeOriginConn{Conn: conn, prefixes: prefixes}, nil
	}}
	edge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrades <- r.Clone(r.Context())
		proxy.ServeHTTP(w, r)
	}))
	edge.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	edge.StartTLS()
	defer edge.Close()

	identity, pin := testStreamIdentity(t)
	edgeHost := net.JoinHostPort("localhost", strconv.Itoa(edge.Listener.Addr().(*net.TCPAddr).Port))
	runTestTunnelEnd(t, Config{
		Role: "iran", Transport: "wss", Port: originPort, Token: testToken,
		StreamTLS: true, StreamIdentityPath: identity, StreamEdge: edgeHost,
	}, "listening")
	rootsDir := t.TempDir()
	runDialer := func(certPath, pin string) ([]byte, error) {
		t.Helper()
		// Isolate the system roots cache and SSL_CERT_FILE from the other tests.
		cmd := exec.Command(os.Args[0], "-test.run", "^TestStreamTLSEdge$")
		cmd.Env = []string{childEndpoint + "=" + edgeHost, "CTUNNEL_TEST_STREAM_PIN=" + pin, "SSL_CERT_FILE=" + certPath, "SSL_CERT_DIR=" + rootsDir}
		return cmd.CombinedOutput()
	}

	if output, err := runDialer(certPath, pin); err != nil {
		t.Fatalf("trusted edge and pinned origin: %v\n%s", err, output)
	}
	select {
	case request := <-upgrades:
		if request.Method != "GET" || request.Proto != "HTTP/1.1" || request.RequestURI != secureWSPath ||
			!strings.EqualFold(request.Header.Get("Connection"), "upgrade") ||
			!strings.EqualFold(request.Header.Get("Upgrade"), "websocket") ||
			request.Header.Get("Sec-WebSocket-Version") != "13" || request.Header.Get("Sec-WebSocket-Key") == "" {
			t.Fatalf("edge saw malformed WebSocket upgrade: %s %s %s %v", request.Method, request.RequestURI, request.Proto, request.Header)
		}
	default:
		t.Fatal("edge saw no WebSocket upgrade")
	}
	select {
	case prefix := <-prefixes:
		// Choose the frame on the clear side of the WSS edge, after the outer
		// TLS session has terminated. The first client frame is a masked
		// binary X25519 public share. A nested ClientHello cannot fit.
		if prefix[0] != 0x82 || prefix[1] != 0x80|32 {
			t.Fatalf("first binary frame after outer TLS got header %x, want 82a0", prefix[:2])
		}
	default:
		t.Fatal("edge saw no inner WebSocket binary frame")
	}
	if output, err := runDialer(certPath+".missing", pin); err == nil || !bytes.Contains(output, []byte("unknown authority")) {
		t.Fatalf("edge without a system-trusted certificate: %v\n%s", err, output)
	}
	_, wrongPin := testStreamIdentity(t)
	if output, err := runDialer(certPath, wrongPin); err == nil || !bytes.Contains(output, []byte("transport TLS public-key pin mismatch")) {
		t.Fatalf("edge with mismatched origin pin: %v\n%s", err, output)
	}
}

type edgeOriginConn struct {
	net.Conn
	prefixes chan<- []byte
	prefix   []byte
}

func (c *edgeOriginConn) Write(p []byte) (int, error) {
	if c.prefixes != nil {
		c.prefix = append(c.prefix, p[:min(len(p), 4096-len(c.prefix))]...)
		_, payload, upgraded := bytes.Cut(c.prefix, []byte("\r\n\r\n"))
		if upgraded && len(payload) >= 2 {
			c.prefixes <- bytes.Clone(payload[:2])
			c.prefixes, c.prefix = nil, nil
		}
	}
	return c.Conn.Write(p)
}

func TestStreamTLSStartupValidation(t *testing.T) {
	identity, pin := testStreamIdentity(t)
	for _, tc := range []struct {
		name   string
		config Config
	}{
		{"disabled-with-pin", Config{Transport: "tcp", StreamPin: pin}},
		{"invalid-pin", Config{Transport: "tcp", StreamTLS: true, StreamPin: "invalid"}},
		{"unsupported-transport", Config{Transport: "udp", StreamTLS: true, StreamPin: pin}},
		{"edge-on-ws", Config{Transport: "ws", StreamTLS: true, StreamPin: pin, StreamEdge: "edge.example"}},
		{"edge-url", Config{Transport: "wss", StreamTLS: true, StreamPin: pin, StreamEdge: "https://edge.example"}},
		{"edge-ip", Config{Transport: "wss", StreamTLS: true, StreamPin: pin, StreamEdge: "127.0.0.1"}},
		{"edge-port", Config{Transport: "wss", StreamTLS: true, StreamPin: pin, StreamEdge: "edge.example:0"}},
		{"missing-identity", Config{Role: "iran", Transport: "tcp", StreamTLS: true, StreamIdentityPath: identity + ".missing"}},
		{"invalid-padding", Config{Transport: "tcp", StreamTLS: true, StreamPin: pin, StreamPadding: -1}},
		{"invalid-jitter", Config{Transport: "tcp", StreamTLS: true, StreamPin: pin, StreamJitter: -time.Millisecond}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.config
			if cfg.Role == "" {
				cfg.Role = "kharej"
			}
			cfg.Port, cfg.RemoteIP, cfg.Token = 1, "127.0.0.1", testToken
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := Run(ctx, cfg, nil); err == nil {
				t.Fatal("invalid config accepted by Run")
			}
		})
	}
}

func startSecureTunnel(t *testing.T, transport string, direct, wrongPin bool, target int) int {
	t.Helper()
	identity, pin := testStreamIdentity(t)
	if wrongPin {
		_, pin = testStreamIdentity(t)
	}
	port, fwd := freePort(t), freePort(t)
	base := Config{
		Transport: transport, Direct: direct, Port: port, Token: testToken, Pool: 1, Conns: 1,
		StreamTLS: true, StreamPadding: 32, StreamJitter: time.Millisecond,
	}
	if transport == "atlas" || transport == "helios" {
		base.StreamPadding, base.StreamJitter = 0, 0
	}
	iran, kharej := base, base
	iran.Role, kharej.Role = "iran", "kharej"
	iran.Forwards = []Forward{{Listen: fwd, Target: target}}
	if direct {
		iran.RemoteIP, iran.StreamPin, kharej.StreamIdentityPath = "127.0.0.1", pin, identity
		runTestTunnelEnd(t, kharej, "listening")
		runTestTunnelEnd(t, iran, "connection(s)")
	} else {
		kharej.RemoteIP, kharej.StreamPin, iran.StreamIdentityPath = "127.0.0.1", pin, identity
		runTestTunnelEnd(t, iran, "listening")
		runTestTunnelEnd(t, kharej, "connection(s)")
	}
	return fwd
}

func runTestTunnelEnd(t *testing.T, cfg Config, readyLog string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	ready := make(chan struct{}, 1)
	cfg.Logf = func(format string, _ ...any) {
		if strings.Contains(format, readyLog) {
			select {
			case ready <- struct{}{}:
			default:
			}
		}
	}
	go func() { result <- Run(ctx, cfg, nil) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-result:
			if err != nil {
				t.Errorf("stopping %s: %v", cfg.Role, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s did not stop on cancellation", cfg.Role)
		}
	})
	select {
	case <-ready:
	case err := <-result:
		result <- nil
		t.Fatalf("%s exited before starting: %v", cfg.Role, err)
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not report startup", cfg.Role)
	}
}

func testStreamIdentity(t *testing.T) (path, pin string) {
	t.Helper()
	path = streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, pin
}

func halfCloseBackend(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				request, err := io.ReadAll(conn)
				if err == nil {
					_, _ = conn.Write(request)
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func loopbackAddress(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func TestWebSocketQueueOwnsOnlyAcceptedCapacity(t *testing.T) {
	w := &wsListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	queued, peer := net.Pipe()
	defer queued.Close()
	defer peer.Close()
	w.enqueue(queued)
	checkClosed := func() {
		t.Helper()
		c, remote := net.Pipe()
		defer c.Close()
		defer remote.Close()
		w.enqueue(c)
		remote.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := remote.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("unclaimed socket: got %v, want EOF", err)
		}
	}
	checkClosed() // full queue
	if got := <-w.conns; got != queued {
		t.Fatal("pending socket was replaced")
	}
	close(w.done)
	checkClosed() // listener stopped with room in the queue
}
