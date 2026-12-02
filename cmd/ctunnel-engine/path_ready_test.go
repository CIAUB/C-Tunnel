package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/tunnel"
)

func TestL4EnginePublishesReadinessAfterCarrierBind(t *testing.T) {
	oldReady, oldL4 := tunnel.EngineReadyDir, tunnel.L4Dir
	tunnel.EngineReadyDir, tunnel.L4Dir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { tunnel.EngineReadyDir, tunnel.L4Dir = oldReady, oldL4 })
	id := strings.Repeat("d", 32)
	t.Setenv("INVOCATION_ID", id)
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	cfg := config{name: "ready-test", dev: "ct-ready-test", kind: "tcp", role: "kharej", localIP: "127.0.0.1", remoteIP: "127.0.0.2", secret: strings.Repeat("a", 64), port: port}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	marker := filepath.Join(tunnel.EngineReadyDir, cfg.name)
	if err := runL4Context(ctx, cfg); err == nil {
		t.Fatal("occupied carrier port accepted")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unbound carrier published readiness: %v", err)
	}
	probe.Close()
	done := make(chan error, 1)
	go func() { done <- runL4Context(ctx, cfg) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("engine failed: %v", err)
		}
	}()
	for {
		if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) == id {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("bound carrier never published its systemd invocation")
		case <-time.After(10 * time.Millisecond):
		}
	}
	c, err := net.DialTimeout("tcp4", probe.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("carrier was not listening at publication: %v", err)
	}
	c.Close()
}
