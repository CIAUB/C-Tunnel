//go:build browser

package webpanel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/version"
)

// Run with Playwright and Chromium installed:
// go test -tags browser -run '^TestBrowserPanelAPI$' ./pkg/webpanel
func TestBrowserPanelAPI(t *testing.T) {
	panel, store, _ := setup(t)
	const atlasName = "atlas-ui"
	l4dir, origRun := tunnel.L4Dir, tunnel.Run
	tunnel.L4Dir = t.TempDir()
	t.Cleanup(func() {
		tunnel.L4Dir, tunnel.Run = l4dir, origRun
	})
	unit := tunnel.Unit(catalog.TunnelConfig{Name: atlasName, Method: catalog.MethodAtlas})
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && slices.Contains(args[1:], unit) {
			switch args[0] {
			case "is-active":
				return "active", nil
			case "show":
				return "Id=" + unit + "\nActiveState=active\n", nil
			}
		}
		return origRun(name, args...)
	}
	dir := filepath.Join(tunnel.L4Dir, tunnel.Dev(atlasName))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"links": "1\n",
		"atlas": "udp 3 2097152 67108864 3145728 4 536870912 524288\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	input, err := json.Marshal(map[string]string{"base": panel.base, "code": store.PanelCode, "version": version.Version})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "tests", "panel-browser-api.mjs"))
	cmd.Stdin = bytes.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Chromium panel API check: %v\n%s", err, out)
	}
}

// The caller supplies an isolated network namespace containing an UP ct-xgre
// device. Unit state and the bound ping reply are deterministic fixtures.
func TestBrowserXGREPeerTransitions(t *testing.T) {
	if os.Getenv("CTUNNEL_BROWSER_XGRE") == "" {
		t.Skip("requires an isolated ct-xgre network device")
	}
	name := "xgre"
	live := os.Getenv("CTUNNEL_BROWSER_XGRE_LIVE") == "1"
	if live {
		name = "iran"
		mapping, err := os.ReadFile("/proc/self/uid_map")
		if err != nil {
			t.Fatal(err)
		}
		fields := strings.Fields(string(mapping))
		if len(fields) != 3 {
			t.Fatalf("expected private single-user mapping, got %q", mapping)
		}
		hostUID, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil || fields[0] != "0" || hostUID == 0 || fields[2] != "1" {
			t.Fatalf("refusing networking changes outside mapped test namespace")
		}
		ns, err := exec.Command("ip", "netns", "identify").Output()
		if err != nil || strings.TrimSpace(string(ns)) != "iran" {
			t.Fatal("expected private iran network namespace")
		}
		if _, err := os.Stat("/run/netns/kharej"); err != nil {
			t.Fatal(err)
		}
	}
	if dev, err := net.InterfaceByName(tunnel.Dev(name)); err != nil || dev.Flags&net.FlagUp == 0 {
		t.Fatalf("test requires an UP %s interface", tunnel.Dev(name))
	}
	panel, store, _ := setup(t)
	tc := catalog.TunnelConfig{Name: name, Method: "xgre", Reverse: true, Role: "iran", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2"}
	if live {
		tc.LocalIP, tc.RemoteIP = "2001:db8::1", "2001:db8::2"
	}
	if err := tunnel.Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(tc); err != nil {
		t.Fatal(err)
	}
	flag := filepath.Join(t.TempDir(), "online")
	if err := os.WriteFile(flag, []byte("up"), 0600); err != nil {
		t.Fatal(err)
	}
	tunnel.Run = func(command string, args ...string) (string, error) {
		switch command {
		case "systemctl":
			if args[0] == "show" {
				return "Id=" + tunnel.Unit(tc) + "\nActiveState=active\n", nil
			}
			return "active", nil
		case "ip", "ping":
			if live {
				out, err := exec.Command(command, args...).CombinedOutput()
				return string(out), err
			}
			if command == "ip" {
				return fmt.Sprintf(`[{"dst":%q,"from":%q,"dev":%q}]`, tc.TunRemote4, tc.TunLocal4, tunnel.Dev(tc.Name)), nil
			}
			if !slices.Equal(args, []string{"-4", "-n", "-I", tc.TunLocal4, "-c", "1", "-w", "1", tc.TunRemote4}) {
				return "", errors.New("unexpected ping")
			}
			_, err := os.Stat(flag)
			return "", err
		default:
			return "", errors.New("unavailable in fixture")
		}
	}
	input, _ := json.Marshal(map[string]any{"base": panel.base, "code": store.PanelCode, "flag": flag, "name": name, "live": live})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "tests", "panel-browser-peers.mjs"))
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("headless peer transitions: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
