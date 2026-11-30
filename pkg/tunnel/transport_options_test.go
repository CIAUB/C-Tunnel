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
