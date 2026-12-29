package catalog

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupLinkRoundTrip(t *testing.T) {
	orig := TunnelConfig{
		Name:       "t1",
		Role:       "iran",
		Method:     "dtls-1.3",
		LocalIP:    "198.51.100.10",
		RemoteIP:   "203.0.113.20",
		TunLocal4:  "10.77.1.1",
		TunRemote4: "10.77.1.2",
		Port:       24081,
		MTU:        1420,
		Token:      GenerateToken(),
		Ports:      []string{"443", "2053=8443"},
	}

	link, err := EncodeSetupLink(orig)
	if err != nil {
		t.Fatalf("EncodeSetupLink failed: %v", err)
	}
	peer, err := DecodeSetupLink(link)
	if err != nil {
		t.Fatalf("DecodeSetupLink failed: %v", err)
	}
	if peer.Role != "kharej" {
		t.Fatalf("expected peer role kharej, got %s", peer.Role)
	}
	if peer.LocalIP != orig.RemoteIP || peer.RemoteIP != orig.LocalIP {
		t.Fatalf("IPs were not swapped for peer")
	}
	if peer.TunLocal4 != orig.TunRemote4 || peer.TunRemote4 != orig.TunLocal4 {
		t.Fatalf("inner tunnel IPs were not swapped for peer")
	}
	if peer.Token != orig.Token {
		t.Fatalf("token mismatch")
	}
}

func TestQUICSetupLinkRequiresProtectedEnvelope(t *testing.T) {
	tc := TunnelConfig{Name: "ir-quic", Method: MethodQUICDatagram, Role: "iran", Token: GenerateToken()}
	flat, err := json.Marshal(tc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSetupLink("ctunnel://" + base64.RawURLEncoding.EncodeToString(flat)); err == nil {
		t.Fatal("accepted a QUIC link without its protected envelope")
	}
	link, err := EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if !peer.StreamTLS {
		t.Fatal("QUIC setup link must enable pinned TLS")
	}
}

func TestAtlasUsesPinnedReverseSetup(t *testing.T) {
	m, ok := LookupMethod("53")
	if !ok || m.Name != MethodAtlas || m.Family != FamilyReverseL4 || !m.Available(true) || m.Available(false) ||
		!m.SupportsIPv6Endpoint() || !m.RequiresPinnedTLS() || !m.NeedsPort {
		t.Fatalf("Atlas catalog entry: %+v", m)
	}
	tc := TunnelConfig{Name: "ir-atlas", Role: "iran", Method: MethodAtlas, Reverse: true, Token: GenerateToken(), StreamPin: strings.Repeat("a", 64), SendRealClientIP: true}
	link, err := EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if peer.Role != "kharej" || !peer.Reverse || !peer.StreamTLS || peer.StreamPin != tc.StreamPin || peer.Token != tc.Token ||
		!peer.SendRealClientIP || peer.SupportsAdaptiveFEC() || peer.QUICObfuscate || peer.QUICCongestion != "" {
		t.Fatalf("Atlas peer config did not retain the protected Reverse settings")
	}
	raw, err := json.Marshal(tc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSetupLink("ctunnel://" + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("accepted a flat Atlas setup link without protected settings")
	}
	tc.Reverse, tc.DirectL4, tc.StreamTLS = false, true, true
	if _, err := EncodeSetupLink(tc); err == nil {
		t.Fatal("encoded an Atlas setup link in Direct mode")
	}
	raw, err = json.Marshal(map[string]TunnelConfig{"transport_v2": tc})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSetupLink("ctunnel://" + base64.RawURLEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("accepted a protected Atlas setup link in Direct mode")
	}
}

func TestLookupAllMethods(t *testing.T) {
	if len(Methods) != 54 {
		t.Fatalf("expected 54 methods, got %d", len(Methods))
	}
	ids := map[int]string{}
	active, legacy, frp := 0, 0, 0
	for _, m := range Methods {
		if other, dup := ids[m.ID]; dup {
			t.Fatalf("ID %d used by both %s and %s", m.ID, other, m.Name)
		}
		ids[m.ID] = m.Name
		if m.Legacy {
			legacy++
		} else {
			active++
		}
		if m.SupportsFRP {
			frp++
		}
	}
	if active != 23 || legacy != 31 {
		t.Fatalf("active=%d legacy=%d, want 23 active and 31 legacy", active, legacy)
	}
	if frp != 5 {
		t.Fatalf("SupportsFRP count = %d, want 5 (xgre, xgre-ip, 6to4, ipip, gre)", frp)
	}
	if _, ok := LookupMethod("udp-hop"); ok {
		t.Fatal("udp-hop is still listed")
	}
	for _, m := range Methods {
		got, ok := LookupMethod(m.Name)
		if !ok || got.ID != m.ID {
			t.Fatalf("LookupMethod(%s) failed", m.Name)
		}
	}
	direct := map[string]bool{
		"ipip": true, "gre": true, "xgre": true, "wireguard": true, "eoip": true, "vxlan": true,
		"stealth-tcp": true, "stealth-ws": true, "game-udp": true, "game-fec": true, "game-dup": true,
	}
	reverse := map[string]bool{
		"ipip": true, "gre": true, "xgre": true, "stealth-tcp": true, "stealth-ws": true,
		"game-udp": true, "game-fec": true, "game-dup": true, "game-kcp": true,
		"tcp": true, "tcpmux": true, "ws": true, "wsmux": true, "wss": true, "wssmux": true, "udp": true, MethodQUICDatagram: true, MethodAtlas: true, MethodHelios: true, MethodFakeTCP: true,
	}
	for _, m := range Methods {
		if m.Available(false) != direct[m.Name] || m.Available(true) != reverse[m.Name] {
			t.Errorf("%s availability: Direct=%t Reverse=%t, want Direct=%t Reverse=%t",
				m.Name, m.Available(false), m.Available(true), direct[m.Name], reverse[m.Name])
		}
		if m.Legacy == (direct[m.Name] || reverse[m.Name]) {
			t.Errorf("%s legacy=%t, want %t", m.Name, m.Legacy, !direct[m.Name] && !reverse[m.Name])
		}
	}
}

func TestDTLS13SeamlessMigrationToGameDTLS(t *testing.T) {
	m, ok := LookupMethod("dtls-1.3")
	if !ok || m.Name != "game-dtls" || m.Family != FamilyGaming || m.ID != 21 || !m.Legacy {
		t.Fatalf("LookupMethod(dtls-1.3) = %+v, ok=%v", m, ok)
	}

	dir := t.TempDir()
	raw := `{
  "panel_code": "testcode1234",
  "tunnels": [
    {"name": "old-dtls", "role": "iran", "method": "dtls-1.3", "backup_method": "dtls-1.3", "reverse": true, "local_ip": "198.51.100.1", "remote_ip": "0.0.0.0", "port": 24001},
    {"name": "old-turbo", "role": "iran", "method": "gre", "carrier": true, "local_ip": "198.51.100.1", "remote_ip": "203.0.113.1", "port": 24002},
    {"name": "old-wg", "role": "iran", "method": "wireguard", "local_ip": "198.51.100.1", "remote_ip": "203.0.113.2", "port": 51821}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tunnels) != 3 {
		t.Fatalf("expected 3 tunnels, got %d", len(st.Tunnels))
	}
	if st.Tunnels[0].Method != "game-dtls" || st.Tunnels[0].BackupMethod != "game-dtls" || st.Tunnels[0].Profile != ProfileEco {
		t.Fatalf("dtls-1.3 not migrated cleanly: %+v", st.Tunnels[0])
	}
	if st.Tunnels[1].Profile != ProfileTurbo {
		t.Fatalf("legacy carrier tunnel should default to turbo, got %+v", st.Tunnels[1])
	}
	if st.Tunnels[2].Method != "wireguard" || st.Tunnels[2].Profile != ProfileEco {
		t.Fatalf("legacy wireguard tunnel should stay manageable with eco default: %+v", st.Tunnels[2])
	}
}

func TestGameKCPCatalogAndBackwardCompat(t *testing.T) {
	m, ok := LookupMethod("49")
	if !ok || m.Name != "game-kcp" || m.Family != FamilyGaming || m.Legacy || !m.NeedsPort || !m.Userspace {
		t.Fatalf("unexpected game-kcp entry: %+v ok=%v", m, ok)
	}
	if !m.L4() || !m.Gaming() || !m.Original() || !m.SupportsIPv6Endpoint() || !m.Available(true) || m.Available(false) {
		t.Fatalf("unexpected game-kcp flags: L4=%v Gaming=%v Original=%v IPv6=%v Rev=%v Dir=%v",
			m.L4(), m.Gaming(), m.Original(), m.SupportsIPv6Endpoint(), m.Available(true), m.Available(false))
	}

	dir := t.TempDir()
	raw := `{
  "panel_code": "testcode1234",
  "tunnels": [
    {"name": "gm-rev", "role": "iran", "method": "game-kcp", "reverse": true, "local_ip": "198.51.100.1", "remote_ip": "0.0.0.0", "port": 24049, "ports": ["27015"]},
    {"name": "gm-dir", "role": "iran", "method": "game-kcp", "direct_l4": true, "local_ip": "198.51.100.1", "remote_ip": "203.0.113.9", "port": 24050, "ports": ["27016"]}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tunnels) != 2 {
		t.Fatalf("expected 2 tunnels, got %d", len(st.Tunnels))
	}
	if st.Tunnels[0].Method != "game-kcp" || !st.Tunnels[0].Reverse || st.Tunnels[0].LegacyDirectL4() || !st.Tunnels[0].InterfaceLess() || st.Tunnels[0].Profile != ProfileEco {
		t.Fatalf("unexpected reverse game-kcp config: %+v", st.Tunnels[0])
	}
	if st.Tunnels[1].Method != "game-kcp" || !st.Tunnels[1].DirectL4 || !st.Tunnels[1].LegacyDirectL4() || !st.Tunnels[1].InterfaceLess() || st.Tunnels[1].Profile != ProfileEco {
		t.Fatalf("unexpected legacy direct game-kcp config: %+v", st.Tunnels[1])
	}
}

func TestCorruptStateIsNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(dir); err == nil {
		t.Fatal("corrupt state.json loaded without error")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if string(b) != "{broken" {
		t.Fatal("corrupt state.json was overwritten")
	}
}

func TestTokenFromSecret(t *testing.T) {
	a, err := TokenFromSecret("my shared phrase")
	b, _ := TokenFromSecret("  my shared phrase ")
	if err != nil || a != b || len(a) != 64 {
		t.Fatalf("phrase must give one stable 64-hex token: %q %q %v", a, b, err)
	}
	if c, _ := TokenFromSecret("another phrase!"); c == a {
		t.Fatal("different phrases gave the same token")
	}
	hexTok := GenerateToken()
	if got, _ := TokenFromSecret(strings.ToUpper(hexTok)); got != hexTok {
		t.Fatal("a 64-hex token must be used as is")
	}
	if _, err := TokenFromSecret("short"); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestOneLineInstallCommand(t *testing.T) {
	tc := TunnelConfig{
		Name: "kh1", Role: "iran", Method: "ws", Reverse: true,
		LocalIP: "198.51.100.1", RemoteIP: "203.0.113.2", Port: 24001,
		Token: GenerateToken(), Profile: ProfileTurbo,
	}
	link, err := EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	cmd := OneLineInstallCommand(link)
	want := `sudo bash -c "$(curl -sL ` + DefaultInstallScriptURL + `)" -- --apply-link '` + link + `'`
	if cmd != want {
		t.Fatalf("OneLineInstallCommand = %q, want %q", cmd, want)
	}
	for _, bad := range []string{
		"",
		"ctunnel://",
		"http://example.com/x",
		"ctunnel://abc'def",
		"ctunnel://abc;id",
		"ctunnel://abc def",
		"ctunnel://" + strings.Repeat("a", 8200),
	} {
		if got := OneLineInstallCommand(bad); got != "" {
			t.Fatalf("OneLineInstallCommand accepted unsafe link %q -> %q", bad, got)
		}
	}
}

func TestCatalogLabelsContainNoPersianOrArabicText(t *testing.T) {
	check := func(field, s string) {
		t.Helper()
		for _, r := range s {
			if r >= 0x0600 && r <= 0x06FF {
				t.Errorf("%s contains Persian/Arabic rune %U in %q", field, r, s)
				return
			}
		}
	}
	for _, m := range Methods {
		check("Name", m.Name)
		check("Title", m.Title)
		check("Summary", m.Summary)
		check("Family", string(m.Family))
	}
	for _, p := range []string{ProfileAuto, ProfileEco, ProfileTurbo, ProfileHyper} {
		check("ProfileLabel", ProfileLabel(p))
		for _, live := range []string{ProfileEco, ProfileTurbo, ProfileHyper} {
			check("DisplayProfile", DisplayProfile(p, live))
		}
	}
}
