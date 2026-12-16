package tunnel

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestAdaptiveFECTunnelOptions(t *testing.T) {
	tc := iranTunnel("game-fec", "203.0.113.2")
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	fixedMTU := tc.MTU
	tc.FECMode, tc.MTU = catalog.FECAdaptive, 0
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	if tc.MTU != fixedMTU-8 {
		t.Fatalf("adaptive MTU = %d, fixed MTU = %d", tc.MTU, fixedMTU)
	}
	peer := transportOptionsPeer(t, tc)
	if peer.FECMode != catalog.FECAdaptive {
		t.Fatalf("peer FEC mode = %q", peer.FECMode)
	}
	tc.NoInterface = true
	if err := Normalize(&tc, nil); err == nil {
		t.Fatal("accepted adaptive FEC without a TUN interface")
	}
	tc.Method, tc.NoInterface = "game-udp", false
	if err := Normalize(&tc, nil); err == nil {
		t.Fatal("accepted adaptive FEC for a method without FEC")
	}
}

func TestFakeTCPSetupOptions(t *testing.T) {
	tc := iranTunnel("faketcp", "203.0.113.2")
	guard := false
	tc.FakeTCPHandshake, tc.FakeTCPRSTGuard = true, &guard
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	peer := transportOptionsPeer(t, tc)
	if !peer.FakeTCPHandshake || peer.FakeTCPRSTGuard == nil || *peer.FakeTCPRSTGuard {
		t.Fatal("setup link did not preserve FakeTCP settings")
	}
	dir := t.TempDir()
	if err := WriteEnv(dir, peer); err != nil {
		t.Fatal(err)
	}
	env, err := ParseEnv(filepath.Join(EnvDir(dir), peer.Name+".env"))
	if err != nil {
		t.Fatal(err)
	}
	if env["FAKETCP_HANDSHAKE"] != "1" || env["FAKETCP_RST_GUARD"] != "0" {
		t.Fatal("generated env did not preserve FakeTCP settings")
	}
	peer.Method = "game-udp"
	if err := Normalize(&peer, nil); err == nil {
		t.Fatal("accepted FakeTCP options on another method")
	}
}

func transportOptionsPeer(t *testing.T, tc catalog.TunnelConfig) catalog.TunnelConfig {
	t.Helper()
	link, err := catalog.EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "ctunnel://"))
	if err != nil {
		t.Fatal(err)
	}
	var legacy catalog.TunnelConfig
	if err := json.Unmarshal(raw, &legacy); err != nil || legacy.Name != "" || legacy.Method != "" || legacy.Token != "" {
		t.Fatal("old importers could import a link and ignore the opt-in options")
	}
	peer, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func TestMultiIPSetupAndEnv(t *testing.T) {
	tc := iranTunnel("tcp", "203.0.113.2")
	tc.RemoteAlternates = []string{" ::ffff:203.0.113.3 ", "203.0.113.4"}
	tc.SendRealClientIP, tc.BackupMethod = true, "tcpmux"
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	peer := transportOptionsPeer(t, tc)
	if peer.PathCount() != 3 || !peer.SendRealClientIP || peer.BackupPort == 0 || peer.BackupPort != tc.BackupPort {
		t.Fatalf("incomplete multipath peer: paths=%d, proxy=%t, backup port=%d", peer.PathCount(), peer.SendRealClientIP, peer.BackupPort)
	}
	for i, want := range []string{"203.0.113.2", "203.0.113.3", "203.0.113.4"} {
		local, remote := peer.PathIPs(i)
		if local != want || remote != tc.LocalIP {
			t.Fatalf("peer path %d = %s/%s", i, local, remote)
		}
	}
	if !strings.Contains(Env(peer), `MULTIPATH="1"`) {
		t.Fatal("missing explicit source binding for multipath peer")
	}
	raw, err := json.Marshal(tc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.DecodeSetupLink("ctunnel://" + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("unversioned multi-IP setup accepted")
	}
}

func TestRejectInvalidAlternatePaths(t *testing.T) {
	tests := map[string]func(*catalog.TunnelConfig){
		"wildcard primary":  func(c *catalog.TunnelConfig) { c.RemoteIP = "" },
		"duplicate primary": func(c *catalog.TunnelConfig) { c.RemoteAlternates = []string{"::ffff:203.0.113.2"} },
		"too many":          func(c *catalog.TunnelConfig) { c.RemoteAlternates = make([]string, 8) },
		"unequal lengths":   func(c *catalog.TunnelConfig) { c.LocalAlternates = []string{"198.51.100.3", "198.51.100.4"} },
		"different family":  func(c *catalog.TunnelConfig) { c.RemoteAlternates = []string{"2001:db8::3"} },
		"multicast":         func(c *catalog.TunnelConfig) { c.RemoteAlternates = []string{"224.0.0.1"} },
		"invalid address":   func(c *catalog.TunnelConfig) { c.RemoteAlternates = []string{"other-peer"} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			tc := iranTunnel("tcp", "203.0.113.2")
			tc.RemoteAlternates = []string{"203.0.113.3"}
			mutate(&tc)
			if err := Normalize(&tc, nil); err == nil {
				t.Fatal("invalid paths accepted")
			}
		})
	}
}

func TestRealClientIPSetupAndEnv(t *testing.T) {
	for _, method := range []string{"tcp", "udp", "quic-datagram", "stealth-ws"} {
		tc := iranTunnel(method, "203.0.113.2")
		tc.NoInterface = method == "stealth-ws"
		tc.SendRealClientIP = true
		tc.Ports = []string{"9000=8443"}
		if method == "quic-datagram" {
			tc.FECMode = catalog.FECAdaptive
		}
		if err := Normalize(&tc, nil); err != nil {
			t.Fatal(err)
		}
		peer := transportOptionsPeer(t, tc)
		if !peer.SendRealClientIP || peer.Role != "kharej" || peer.FECMode != tc.FECMode {
			t.Fatalf("%s setup link lost peer options", method)
		}
		if !strings.Contains(Env(peer), `SEND_REAL_CLIENT_IP="1"`) {
			t.Fatalf("%s env missing option", method)
		}
		raw, err := json.Marshal(tc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := catalog.DecodeSetupLink("ctunnel://" + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
			t.Fatalf("%s accepted a flat opt-in link", method)
		}
	}
	tc := iranTunnel("gre", "203.0.113.2")
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(Env(tc), "SEND_REAL_CLIENT_IP") {
		t.Fatal("default config changed the engine environment")
	}
	link, err := catalog.EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "ctunnel://"))
	if err != nil || strings.Contains(string(raw), "send_real_client_ip") {
		t.Fatal("default setup link must omit opt-in")
	}
	tc.SendRealClientIP = true
	if err := Normalize(&tc, nil); err == nil {
		t.Fatal("accepted PROXY protocol for a kernel tunnel")
	}
}

func TestReturnLinkPreservesLocalForwardRules(t *testing.T) {
	stubRunner(t)
	oldLock := LockDir
	LockDir = t.TempDir()
	t.Cleanup(func() { LockDir = oldLock })
	st, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	iran := iranTunnel("tcp", "203.0.113.20")
	iran.Name, iran.Reverse, iran.Ports = "ir-local", true, []string{"9000=8443"}
	if err := Save(st, &iran); err != nil {
		t.Fatal(err)
	}
	kharej := catalog.PeerConfig(iran)
	kharej.SendRealClientIP = true
	if err := Normalize(&kharej, nil); err != nil {
		t.Fatal(err)
	}
	returned := transportOptionsPeer(t, kharej)
	if err := Import(st, &returned); err != nil {
		t.Fatal(err)
	}
	if !returned.SendRealClientIP || strings.Join(returned.Ports, ",") != "9000=8443" {
		t.Fatal("peer settings lost local forward rules")
	}
	other := returned
	other.RemoteIP, other.Ports = "203.0.113.21", nil
	other.Port++ // Reverse listeners on the same host need distinct ports.
	if err := Import(st, &other); err != nil {
		t.Fatal(err)
	}
	if other.Name == iran.Name || len(other.Ports) != 0 {
		t.Fatal("a different peer inherited the existing tunnel's forward rules")
	}
	returned.Ports = []string{}
	if err := Import(st, &returned); err != nil || len(returned.Ports) != 0 {
		t.Fatalf("explicitly clearing forward rules failed: %v", err)
	}
}
