package l4

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"ctunnel/pkg/localproxy"
	"ctunnel/pkg/socks"
)

func TestEncryptedTunnelBuiltInProxy(t *testing.T) {
	// All traffic in this test stays on loopback. The production resolver
	// rejects loopback destinations, so allow the isolated test origin here.
	targetPolicy := socks.Target
	socks.Target = net.IP.IsLoopback
	t.Cleanup(func() { socks.Target = targetPolicy })

	const payload = "encrypted tunnel proxy integration"
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer origin.Close()

	for _, tt := range []struct {
		transport string
		kind      localproxy.Kind
		direct    bool
	}{
		{transport: "tcp", kind: localproxy.HTTP, direct: true},
		{transport: "ws", kind: localproxy.SOCKS5},
		{transport: "wss", kind: localproxy.HTTP},
		{transport: "wssmux", kind: localproxy.SOCKS5, direct: true},
	} {
		t.Run(tt.transport+"/"+string(tt.kind), func(t *testing.T) {
			cfg := localproxy.Config{
				Enabled: true, Type: tt.kind, BindScope: localproxy.BindLoopback,
				Port: freePort(t), Username: "fixture-user", Password: "fixture-pass",
			}
			startTestProxy(t, cfg)
			forward := startSecureTunnel(t, tt.transport, tt.direct, false, cfg.Port)
			proxyURL := &url.URL{
				Scheme: string(tt.kind),
				Host:   loopbackAddress(forward),
				User:   url.UserPassword(cfg.Username, cfg.Password),
			}
			transport := origin.Client().Transport.(*http.Transport).Clone()
			transport.Proxy = http.ProxyURL(proxyURL)
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			response, err := client.Get(origin.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK || string(body) != payload {
				t.Fatalf("proxy response %d, %q, error %v", response.StatusCode, body, err)
			}
		})
	}
}

func startTestProxy(t *testing.T, cfg localproxy.Config) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var result error
	go func() {
		result = localproxy.Serve(ctx, cfg)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
			if result != nil && !errors.Is(result, context.Canceled) {
				t.Errorf("stopping built-in proxy: %v", result)
			}
		case <-time.After(5 * time.Second):
			t.Error("built-in proxy did not stop")
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", cfg.Addr(), 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		select {
		case <-done:
			t.Fatalf("built-in proxy stopped before startup: %v", result)
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("built-in proxy did not start")
}
