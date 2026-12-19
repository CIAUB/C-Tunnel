package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/tunnel"
)

// Exercise the same cmd_up dispatch as ExecStartPre, without the system lock
// or access to the host's network administration tools.
func reverseL4PreStart(t *testing.T, dir string, tc catalog.TunnelConfig) {
	t.Helper()
	if got := tunnel.Unit(tc); got != "ctunnel-engine@"+tc.Name+".service" {
		t.Fatalf("unexpected service %s", got)
	}
	script, err := os.ReadFile("../../scripts/ctunnel-kernel.sh")
	if err != nil {
		t.Fatal(err)
	}
	defs, _, ok := strings.Cut(string(script), "\ncase \"${1:-}\" in")
	if !ok {
		t.Fatal("kernel helper entry point not found")
	}
	cmd := exec.Command("bash", "-c", defs+`
links_down() { :; }
fw_clear() { :; }
modload() { :; }
cmd_up "$1"
`, "ctunnel-kernel", tc.Name)
	cmd.Env = []string{"CT_DIR=" + dir, "PATH=" + t.TempDir()}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%s ExecStartPre: %v: %s", tc.Role, err, out)
	}
}

func TestAtlasServiceStartup(t *testing.T) {
	testReverseServiceStartup(t, catalog.MethodAtlas, true)
}

func TestHeliosServiceStartup(t *testing.T) { testReverseServiceStartup(t, catalog.MethodHelios, true) }

func TestWebSocketServiceStartup(t *testing.T) {
	for _, method := range []string{"ws", "wsmux", "wss", "wssmux"} {
		t.Run(method, func(t *testing.T) { testReverseServiceStartup(t, method, false) })
		t.Run(method+"-protected", func(t *testing.T) { testReverseServiceStartup(t, method, true) })
	}
}

func testReverseServiceStartup(t *testing.T, method string, protected bool) {
	t.Helper()
	oldFailover, oldLock := tunnel.FailoverDir, tunnel.LockDir
	tunnel.FailoverDir, tunnel.LockDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() { tunnel.FailoverDir, tunnel.LockDir = oldFailover, oldLock })
	backend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	forward, port := pathTestPort(t), pathTestPort(t)
	for port == forward {
		port = pathTestPort(t)
	}
	ir := catalog.TunnelConfig{
		Name: "ir-" + method, Role: "iran", Method: method, Reverse: true, StreamTLS: protected && method != catalog.MethodAtlas && method != catalog.MethodHelios,
		LocalIP: "127.0.0.11", RemoteIP: "127.0.0.12", Port: port, SendRealClientIP: true,
		Ports: []string{fmt.Sprintf("%d=%d", forward, backend.Addr().(*net.TCPAddr).Port)},
	}
	listener, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := tunnel.Create(listener, &ir); err != nil {
		t.Fatal(err)
	}
	link, err := catalog.EncodeSetupLink(ir)
	if err != nil {
		t.Fatal(err)
	}
	kh, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := tunnel.Import(dialer, &kh); err != nil {
		t.Fatal(err)
	}
	if !ir.Reverse || !kh.Reverse || !tunnel.IsPassivePeer(ir) || tunnel.IsPassivePeer(kh) || kh.Method != method || kh.Token != ir.Token {
		t.Fatal("setup link changed the method, direction or token")
	}
	reverseL4PreStart(t, listener.Dir, ir)
	reverseL4PreStart(t, dialer.Dir, kh)
	if t.Failed() {
		return
	}

	start := func(dir string, tc catalog.TunnelConfig) *l4.Stats {
		t.Helper()
		cfg, err := loadConfig(tunnel.EnvPath(dir, tc.Name))
		if err != nil {
			t.Fatal(err)
		}
		c, err := l4Config(cfg, dir)
		if err != nil {
			t.Fatal(err)
		}
		if c.Direct || c.Transport != method || c.Role != tc.Role || c.StreamTLS != protected {
			t.Fatalf("%s: wrong transport, role or protection", tc.Role)
		}
		if protected && (c.StreamPin == "" || c.StreamPin != ir.StreamPin) {
			t.Fatalf("%s: missing listener identity", tc.Role)
		}
		c.PeerPinPath = filepath.Join(dir, "peerpin")
		// Keep the test pool small and wait for plain WS to replace each
		// consumed connection before teardown.
		c.Pool, c.Conns = 2, 1
		ready := make(chan struct{})
		c.OnReady = func() { close(ready) }
		st := new(l4.Stats)
		startPathEnd(t, c, st)
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not become ready", tc.Role)
		}
		return st
	}
	server := start(listener.Dir, ir)
	client := start(dialer.Dir, kh)
	wantLinks := int64(1)
	if method == "ws" || method == "wss" {
		wantLinks = 2
	}
	waitForLinks := func() {
		t.Helper()
		until := time.Now().Add(8 * time.Second)
		for server.Links.Load() < wantLinks || client.Links.Load() < wantLinks {
			if time.Now().After(until) {
				t.Fatalf("%s did not establish a link", method)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitForLinks()
	checkPathForward(t, backend, forward, method+"-first")
	until := time.Now().Add(8 * time.Second)
	// Atlas also establishes an authenticated UDP path.
	for method == catalog.MethodAtlas {
		in, _ := server.AtlasStatus()
		out, _ := client.AtlasStatus()
		if in == "udp" && out == "udp" {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("Atlas path: Iran %q, Kharej %q", in, out)
		}
		time.Sleep(10 * time.Millisecond)
	}
	checkPathForward(t, backend, forward, method+"-second")
	waitForLinks()
}
