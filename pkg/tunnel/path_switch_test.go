package tunnel

import (
	"errors"
	"os"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestSwitchPathWritesRuntimeAndKeepsPrimaryOnDisk(t *testing.T) {
	dir := t.TempDir()
	oldDir, oldRun := FailoverDir, Run
	oldProfile := ProfileDir
	ProfileDir = t.TempDir()
	t.Cleanup(func() { ProfileDir = oldProfile })
	FailoverDir = t.TempDir()
	t.Cleanup(func() { FailoverDir, Run = oldDir, oldRun })
	failNext := false
	Run = func(n string, args ...string) (string, error) {
		if args[0] == "is-active" {
			return "inactive", errors.New("inactive")
		}
		if args[0] == "restart" && failNext {
			failNext = false
			return "", errors.New("injected startup failure")
		}
		return "", nil
	}
	st, _ := catalog.LoadStore(dir)
	tc := iranTunnel("tcp", "198.51.100.3")
	tc.RemoteAlternates = []string{"198.51.100.22"}
	tc.BackupMethod = "tcpmux"
	tc.SendRealClientIP = true
	if err := Create(st, &tc); err != nil {
		t.Fatal(err)
	}
	target := Selection{Path: 1, Backup: true}
	if err := SwitchPath(dir, tc, target); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		eff := Effective(tc)
		if eff.RemoteIP != "198.51.100.22" || eff.Method != "tcpmux" || !eff.SendRealClientIP || eff.Token != tc.Token {
			t.Fatalf("unexpected effective state: remote=%s method=%s", eff.RemoteIP, eff.Method)
		}
		e, err := ParseEnv(EnvPath(dir, tc.Name))
		if err != nil || e["REMOTE_IP"] != eff.RemoteIP || e["KIND"] != eff.Method || e["SEND_REAL_CLIENT_IP"] != "1" || e["SECRET"] != tc.Token {
			t.Fatalf("env does not match selection: %v", err)
		}
		persisted, _ := catalog.LoadStore(dir)
		primary, _ := persisted.Find(tc.Name)
		if primary.RemoteIP != tc.RemoteIP || primary.Method != tc.Method || len(primary.RemoteAlternates) != 1 {
			t.Fatal("overwrote primary configuration")
		}
	}
	check()
	if err := ApplyAutoProfile(dir, tc, "turbo"); err != nil {
		t.Fatal(err)
	}
	check()
	if err := SwitchEnabledPath(dir, tc, Selection{}); err == nil {
		t.Fatal("agent restarted a disabled service")
	}
	check()
	changed := tc
	changed.RemoteIP = "198.51.100.44"
	if err := SwitchPath(dir, changed, Selection{}); err == nil {
		t.Fatal("stale configuration was applied")
	}
	check()
	failNext = true
	if err := SwitchPath(dir, tc, Selection{}); err == nil {
		t.Fatal("startup failure hidden")
	}
	check()
	if err := SwitchPath(dir, tc, Selection{Path: 9}); err == nil {
		t.Fatal("out of bounds path accepted")
	}
	check()
	// Old installations wrote only the word backup.
	if err := os.WriteFile(FailoverDir+"/"+tc.Name, []byte("backup\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !OnBackup(tc.Name) || Effective(tc).RemoteIP != tc.RemoteIP {
		t.Fatal("legacy selection not read")
	}
	if err := Save(st, &tc); err != nil || OnBackup(tc.Name) {
		t.Fatalf("edit reset: %v", err)
	}
	if _, err := os.Stat(FailoverDir + "/" + tc.Name); !os.IsNotExist(err) {
		t.Fatalf("old selection left by edit (%s)", strings.TrimSpace(tc.Name))
	}
}
