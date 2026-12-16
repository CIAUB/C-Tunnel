package tunnel

import (
	"os"
	"path/filepath"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestAtlasMode(t *testing.T) {
	tc := iranTunnel(catalog.MethodAtlas, "203.0.113.1")
	tc.Reverse = true
	if err := Normalize(&tc, nil); err != nil || !tc.StreamTLS || !tc.InterfaceLess() {
		t.Fatalf("Atlas setup: tls=%v error=%v", tc.StreamTLS, err)
	}
	for _, change := range []func(*catalog.TunnelConfig){
		func(c *catalog.TunnelConfig) { c.Reverse = false; c.DirectL4 = true },
		func(c *catalog.TunnelConfig) { c.StreamPadding = 1 },
		func(c *catalog.TunnelConfig) { c.QUICCongestion = "reno" },
	} {
		invalid := tc
		change(&invalid)
		if Normalize(&invalid, nil) == nil {
			t.Error("accepted incompatible Atlas settings")
		}
	}
}

func TestAtlasSnapshot(t *testing.T) {
	old := L4Dir
	L4Dir = t.TempDir()
	t.Cleanup(func() { L4Dir = old })
	dir := filepath.Join(L4Dir, Dev("example"))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(line string) Status {
		if err := os.WriteFile(filepath.Join(dir, "atlas"), []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		return ReadAtlasStatus("example")
	}
	s := write("udp 9 1024 33554432 2048 14 536870912 512")
	if s.AtlasPath != "udp" || s.AtlasSwitches != 9 || s.AtlasBufferBytes != 1024 || s.AtlasBufferLimit != 33554432 || s.AtlasBufferPeak != 2048 || s.AtlasBackpressure != 14 || s.AtlasMemoryLimit != 536870912 || s.AtlasUDPQueuedBytes != 512 {
		t.Fatal("missing or swapped counters")
	}
	for _, line := range []string{"tcp 3 2", "udp 9 1024 33554432 2048 -1 536870912 0", "pending 5"} {
		if write(line).AtlasPath != "" {
			t.Errorf("accepted corrupt snapshot %q", line)
		}
	}
}
