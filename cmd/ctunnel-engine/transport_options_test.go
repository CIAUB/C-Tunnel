package main

import (
	"os"
	"path/filepath"
	"testing"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

func TestLoadTransportOptions(t *testing.T) {
	tc := catalog.TunnelConfig{
		Name: "transport", Role: "iran", Method: "game-fec",
		LocalIP: "198.51.100.1", RemoteIP: "203.0.113.2", Port: 3081,
		Token: catalog.GenerateToken(),
	}
	path := filepath.Join(t.TempDir(), "transport.env")
	writeEnv := func() {
		t.Helper()
		if err := os.WriteFile(path, []byte(tunnel.Env(tc)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeEnv()
	cfg, err := loadConfig(path)
	if err != nil || cfg.fecMode != catalog.FECFixed || cfg.fakeTCPHandshake || cfg.fakeTCPDisableRSTGuard {
		t.Fatalf("unexpected legacy defaults: fec=%q handshake=%t disable-guard=%t err=%v", cfg.fecMode, cfg.fakeTCPHandshake, cfg.fakeTCPDisableRSTGuard, err)
	}
	cfg, err = loadConfigWithOverrides(path, map[string]string{"FEC_MODE": catalog.FECAdaptive})
	if err != nil || cfg.fecMode != catalog.FECAdaptive {
		t.Fatalf("adaptive FEC override: fec=%q err=%v", cfg.fecMode, err)
	}
	tc.FECMode, tc.NoInterface = catalog.FECAdaptive, true
	writeEnv()
	if _, err := loadConfig(path); err == nil {
		t.Fatal("accepted adaptive FEC in zero-interface mode")
	}
	tc.Method, tc.FECMode, tc.NoInterface = "faketcp", "", false
	disabled := false
	tc.FakeTCPHandshake, tc.FakeTCPRSTGuard = true, &disabled
	writeEnv()
	cfg, err = loadConfig(path)
	if err != nil || !cfg.fakeTCPHandshake || !cfg.fakeTCPDisableRSTGuard {
		t.Fatalf("FakeTCP options: handshake=%t disable-guard=%t err=%v", cfg.fakeTCPHandshake, cfg.fakeTCPDisableRSTGuard, err)
	}
	cfg, err = loadConfigWithOverrides(path, map[string]string{"FAKETCP_RST_GUARD": "true"})
	if err != nil || !cfg.fakeTCPHandshake || cfg.fakeTCPDisableRSTGuard {
		t.Fatalf("RST guard override: handshake=%t disable-guard=%t err=%v", cfg.fakeTCPHandshake, cfg.fakeTCPDisableRSTGuard, err)
	}
}

func TestLoadRealClientIP(t *testing.T) {
	tc := catalog.TunnelConfig{
		Name: "forward", Role: "iran", Method: "tcpmux", Port: 3081,
		LocalIP: "198.51.100.1", RemoteIP: "203.0.113.2", Token: catalog.GenerateToken(),
		SendRealClientIP: true,
	}
	path := filepath.Join(t.TempDir(), "forward.env")
	if err := os.WriteFile(path, []byte(tunnel.Env(tc)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil || !cfg.sendRealClientIP {
		t.Fatalf("configured real client IP: %t, %v", cfg.sendRealClientIP, err)
	}
	cfg, err = loadConfigWithOverrides(path, map[string]string{"SEND_REAL_CLIENT_IP": "false"})
	if err != nil || cfg.sendRealClientIP {
		t.Fatalf("override off: %t, %v", cfg.sendRealClientIP, err)
	}
	for _, override := range []map[string]string{
		{"SEND_REAL_CLIENT_IP": "sometimes"},
		{"KIND": "game-fec", "SEND_REAL_CLIENT_IP": "1", "NO_INTERFACE": "0"},
	} {
		if _, err := loadConfigWithOverrides(path, override); err == nil {
			t.Fatalf("accepted unsupported config %v", override)
		}
	}
}

func TestLocalUDPBackendSetting(t *testing.T) {
	for _, value := range []string{"", "false", "true", "bad"} {
		t.Setenv("L4_UDP_BACKEND_IPV6", value)
		cfg, err := l4Config(config{}, t.TempDir())
		if (err != nil) != (value == "bad") || cfg.UDPBackendIPv6 != (value == "true") {
			t.Fatalf("value %q: ipv6=%t err=%v", value, cfg.UDPBackendIPv6, err)
		}
	}
}
