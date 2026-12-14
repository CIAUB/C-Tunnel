package l4

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

func TestKCPListenerReleasesUnacceptedSession(t *testing.T) {
	// The established-session gauge is process-wide. Other tests can have
	// graceful KCP closes in flight for several seconds after returning.
	const child = "CTUNNEL_TEST_KCP_BACKLOG"
	if os.Getenv(child) == "" {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKCPListenerReleasesUnacceptedSession$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated listener check: %v\n%s", err, out)
		}
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg := Config{Role: "iran", Transport: "game-dup", Token: testToken, LocalIP: "127.0.0.1", Port: freePort(t)}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	listener, err := listen(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg.Role, cfg.RemoteIP = "kharej", "127.0.0.1"
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	open := func() net.Conn {
		c, err := dial(ctx, &cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("ready")); err != nil {
			c.Close()
			t.Fatal(err)
		}
		return c
	}
	acceptedPeer := open()
	defer acceptedPeer.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	queuedPeer := open()
	defer queuedPeer.Close()
	for kcp.DefaultSnmp.Copy().CurrEstab != 4 {
		select {
		case <-ctx.Done():
			t.Fatal("listener did not create the queued session")
		case <-time.After(time.Millisecond):
		}
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []net.Conn{accepted, acceptedPeer, queuedPeer} {
		_ = c.Close()
	}
	if n := kcp.DefaultSnmp.Copy().CurrEstab; n != 0 {
		t.Fatalf("after listener and all handed-out connections closed, %d KCP sessions remain", n)
	}
}
