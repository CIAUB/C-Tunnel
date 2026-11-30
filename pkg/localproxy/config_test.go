package localproxy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestConfigBindScopeKeepsLegacyFiles(t *testing.T) {
	dir := Dir
	Dir = t.TempDir()
	t.Cleanup(func() { Dir = dir })

	wantDefault := Config{Type: SOCKS5, BindScope: BindLoopback}
	if got := Load(); got != wantDefault {
		t.Fatal("missing config must default to a disabled loopback proxy")
	}
	if err := os.WriteFile(path(), []byte(`{"enabled":true,"type":"socks5","port":1080}`), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy := Load()
	if !legacy.Enabled || legacy.EffectiveBindScope() != BindTunnel {
		t.Fatal("legacy config changed its listener scope")
	}
	if err := os.WriteFile(filepath.Join(Dir, "state.json"), []byte(`{"tunnels":[{"tun_local4":"10.77.1.2"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := legacy.listenerHosts(); !slices.Equal(got, []string{"10.77.1.2"}) {
		t.Fatalf("legacy listeners = %v", got)
	}
	legacy.BindScope = BindLoopback
	if err := Save(legacy); err != nil {
		t.Fatal(err)
	}
	if got := Load(); got != legacy || len(got.listenerHosts()) != 0 {
		t.Fatal("loopback config was not stored or included a tunnel IP")
	}
	stat, err := os.Stat(path())
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0o600 {
		t.Fatalf("proxy config permissions = %04o, want 0600", stat.Mode().Perm())
	}
	invalid := legacy
	invalid.BindScope = "public"
	if err := Save(invalid); err == nil {
		t.Fatal("invalid scope replaced the stored config")
	}
	if got := Load(); got != legacy {
		t.Fatal("invalid settings changed the config")
	}

	for _, invalidFile := range []string{
		`null`, `{`, `{"enabled":true,"type":"ftp","port":1080}`,
		`{"enabled":true,"type":"socks5","port":1080,"username":"u"}`,
	} {
		if err := os.WriteFile(path(), []byte(invalidFile), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := Load(); got != wantDefault {
			t.Fatalf("invalid config %q must default to a disabled loopback proxy", invalidFile)
		}
	}
}

func TestProxyConfigValidation(t *testing.T) {
	for _, test := range []struct {
		name        string
		config      Config
		shouldError bool
	}{
		{"plain socks", Config{Type: SOCKS5, Port: 1080}, false},
		{"authenticated http", Config{Type: HTTP, Port: 8080, BindScope: BindLoopback, Username: "u", Password: "p:secret"}, false},
		{"socks credential too long", Config{Type: SOCKS5, Port: 1080, Username: "u", Password: strings.Repeat("ض", 128)}, true},
		{"http username separator", Config{Type: HTTP, Port: 8080, Username: "invalid:user", Password: "p"}, true},
		{"half credentials", Config{Type: SOCKS5, Port: 1080, Username: "u"}, true},
		{"empty port", Config{Type: SOCKS5}, true},
		{"out of range", Config{Type: HTTP, Port: 65536}, true},
		{"unknown protocol", Config{Type: "ftp", Port: 1080}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.config.Validate(); (err != nil) != test.shouldError {
				t.Fatalf("Validate() = %v, want error %v", err, test.shouldError)
			}
		})
	}
}
