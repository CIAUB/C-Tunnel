package tunnel

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestPeerStatusNeedsAReplyOnTheTunnel(t *testing.T) {
	tc := catalog.TunnelConfig{Name: "example", Method: "gre", TunRemote4: "10.10.0.2"}
	oldRun := Run
	t.Cleanup(func() { Run = oldRun })
	online := false
	Run = func(cmd string, args ...string) (string, error) {
		if cmd != "ping" || !strings.Contains(strings.Join(args, " "), "-I ct-example") {
			t.Fatalf("probe not bound to the tunnel: %s %v", cmd, args)
		}
		if !online {
			return "100% packet loss", errors.New("no replies")
		}
		return "0% packet loss", nil
	}
	local := Status{Service: "active", LinkUp: true}
	if VerifiedPeer(tc, local) {
		t.Fatal("reported an offline peer connected while interface is up")
	}
	online = true
	if !VerifiedPeer(tc, local) {
		t.Fatal("peer replied on tunnel")
	}
	local.Service = "failed"
	if VerifiedPeer(tc, local) {
		t.Fatal("verified a stopped service")
	}
}

func TestPeerStatusIgnoresStaleEngineCounters(t *testing.T) {
	old := L4Dir
	L4Dir = t.TempDir()
	t.Cleanup(func() { L4Dir = old })
	tc := catalog.TunnelConfig{Name: "test", Method: "tcp"}
	dir := filepath.Join(L4Dir, Dev(tc.Name))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "links"), []byte("3"), 0600); err != nil {
		t.Fatal(err)
	}
	st := Status{Service: "active", LinkUp: true}
	if VerifiedPeer(tc, st) {
		t.Fatal("stale counter was accepted as peer evidence")
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "probe.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer c.Close()
			c.Write([]byte("{\"peer_verified\":true}\n"))
		}
	}()
	if !VerifiedPeer(tc, st) {
		t.Fatal("live engine confirmation ignored")
	}
}
