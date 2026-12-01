package localproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"ctunnel/pkg/socks"
)

func startProxy(t *testing.T, c Config) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("proxy did not stop after cancellation")
		}
	})
	waitListening(t, c.Addr())
	return cancel
}

func TestHTTPProxyAuthenticationAndHopHeaders(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Client-Hop") != "" {
			t.Error("proxy forwarded client hop headers")
		}
		w.Header().Set("Connection", "X-Target-Hop")
		w.Header().Set("X-Target-Hop", "local")
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	config := Config{Enabled: true, Type: HTTP, Port: freePort(t), BindScope: BindLoopback, Username: "u", Password: "p"}
	startProxy(t, config)

	for _, test := range []struct {
		password string
		status   int
	}{
		{"wrong", http.StatusProxyAuthRequired},
		{config.Password, http.StatusOK},
	} {
		proxyURL := &url.URL{Scheme: "http", Host: config.Addr(), User: url.UserPassword(config.Username, test.password)}
		transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
		defer transport.CloseIdleConnections()
		client := &http.Client{Timeout: 3 * time.Second, Transport: transport}
		req, err := http.NewRequest(http.MethodGet, target.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Connection", "X-Client-Hop")
		req.Header.Set("X-Client-Hop", "local")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != test.status {
			t.Fatalf("status = %d, want %d, read error %v", resp.StatusCode, test.status, err)
		}
		if test.status == http.StatusOK && (string(body) != "ok" || resp.Header.Get("X-Target-Hop") != "") {
			t.Fatalf("forwarded reply = %q, hop header = %q", body, resp.Header.Get("X-Target-Hop"))
		}
	}
}

func TestProxyCancellationClosesIdlePeers(t *testing.T) {
	for _, kind := range []Kind{SOCKS5, HTTP} {
		t.Run(string(kind), func(t *testing.T) {
			target, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			config := Config{Enabled: true, Type: kind, Port: freePort(t), BindScope: BindLoopback}
			cancel := startProxy(t, config)
			var conn net.Conn
			switch kind {
			case SOCKS5:
				host, portText, _ := net.SplitHostPort(target.Addr().String())
				port, _ := strconv.Atoi(portText)
				conn, err = socks.Dial(config.Addr(), "", "", host, port)
				if err != nil {
					t.Fatal(err)
				}
			case HTTP:
				conn, err = net.DialTimeout("tcp", config.Addr(), 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				addr := target.Addr()
				if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr); err != nil {
					_ = conn.Close()
					t.Fatal(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
				if err != nil || response.StatusCode != http.StatusOK {
					_ = conn.Close()
					t.Fatalf("CONNECT response = %v, %v", response, err)
				}
			}
			defer conn.Close()
			_ = target.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
			upstream, err := target.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			cancel()
			for _, peer := range []net.Conn{conn, upstream} {
				_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
				var b [1]byte
				if n, err := peer.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("expected shutdown EOF from %s, got %d bytes, %v", peer.RemoteAddr(), n, err)
				}
			}
		})
	}
}

func BenchmarkHTTPProxyAuth(b *testing.B) {
	req := httptest.NewRequest(http.MethodConnect, "http://example.test:443", nil)
	req.Header.Set("Proxy-Authorization", "Basic dXNlcjpwYXNzOndvcmQ=")
	p := httpProxy{auth: func(user, password string) bool { return user == "user" && password == "pass:word" }}
	b.ReportAllocs()
	for b.Loop() {
		if !p.authorized(req) {
			b.Fatal("valid credentials rejected")
		}
	}
}
