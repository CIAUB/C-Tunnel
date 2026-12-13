package main

import (
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

func TestRealIPLiveEdit(t *testing.T) {
	// A short directory also keeps the control socket within sockaddr_un.
	sockdir, err := os.MkdirTemp("", "ct-reload-")
	if err != nil {
		t.Fatal(err)
	}
	oldDir, oldRun, oldFailover, oldLock := tunnel.L4Dir, tunnel.Run, tunnel.FailoverDir, tunnel.LockDir
	tunnel.L4Dir, tunnel.FailoverDir, tunnel.LockDir = sockdir, t.TempDir(), t.TempDir()
	t.Cleanup(func() {
		tunnel.L4Dir, tunnel.Run, tunnel.FailoverDir, tunnel.LockDir = oldDir, oldRun, oldFailover, oldLock
		os.RemoveAll(sockdir)
	})
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name != "systemctl" || args[0] != "is-active" {
			t.Fatalf("unexpected service operation %s %v", name, args)
		}
		return "active", nil
	}
	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tc := catalog.TunnelConfig{Name: "demo", Role: "kharej", Method: "tcpmux", Token: strings.Repeat("a", 64), LocalIP: "127.0.0.1", RemoteIP: "127.0.0.2", Index: 1}
	if err := tunnel.Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Upsert(tc); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.WriteEnv(st.Dir, tc); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(tunnel.EnvPath(st.Dir, tc.Name))
	if err != nil {
		t.Fatal(err)
	}
	var enabled atomic.Bool
	stop, err := serveRealIPReload(cfg, &enabled)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, v := range []bool{true, false} {
		tc.SendRealClientIP = v
		handled, err := tunnel.TryUpdateRealClientIP(st, &tc)
		if err != nil || !handled || enabled.Load() != v {
			t.Fatalf("edit to %v: handled=%v live=%v err=%v", v, handled, enabled.Load(), err)
		}
		path := tunnel.EnvPath(st.Dir, tc.Name)
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		handled, err = tunnel.TryUpdateRealClientIP(st, &tc)
		after, statErr := os.Stat(path)
		if err != nil || statErr != nil || !handled || !os.SameFile(before, after) || enabled.Load() != v {
			t.Fatalf("repeated edit rewrote or failed to confirm config: %v %v", err, statErr)
		}

		saved, err := catalog.LoadStore(st.Dir)
		if err != nil {
			t.Fatal(err)
		}
		stored, _ := saved.Find(tc.Name)
		if stored.SendRealClientIP != v {
			t.Fatal("edit not persisted")
		}
	}
	// A second configuration change still needs the ordinary restart lifecycle.
	tc.SendRealClientIP, tc.RateMbps = true, 5
	if handled, err := tunnel.TryUpdateRealClientIP(st, &tc); handled || err != nil {
		t.Fatalf("combined edit: %v %v", handled, err)
	}
	tc.RateMbps = 0
	// An absent live endpoint (e.g. an older running engine) must leave both
	// persisted representations unchanged and preserve the running service.
	if err := os.Remove(tunnel.RealIPReloadSocket(tc.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if handled, err := tunnel.TryUpdateRealClientIP(st, &tc); !handled || err == nil {
		t.Fatalf("missing socket: %v %v", handled, err)
	}
	tunnel.Run = func(string, ...string) (string, error) { return "", errors.New("bus unavailable") }
	if handled, err := tunnel.TryUpdateRealClientIP(st, &tc); !handled || err == nil {
		t.Fatalf("unknown service state: %v %v", handled, err)
	}
	restored, err := loadConfig(tunnel.EnvPath(st.Dir, tc.Name))
	if err != nil || restored.sendRealClientIP {
		t.Fatal("env rollback failed", err)
	}
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return "inactive", errors.New("inactive")
		}
		return "", nil
	}
	// A saved edit and an identical import should both proceed to startup.
	for _, option := range []bool{true, true} {
		tc.SendRealClientIP = option
		live, err := tunnel.ImportForApply(st, &tc)
		if err != nil || live {
			t.Fatalf("stopped import should start its service: live=%t, %v", live, err)
		}
	}
}
