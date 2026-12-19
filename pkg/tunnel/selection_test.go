package tunnel

import (
	"encoding/json"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestNewSelectionBlocksLegacyModes(t *testing.T) {
	stubRunner(t)
	for _, item := range []struct {
		method, backup          string
		directL4, zero, reverse bool
	}{
		{"tcp", "", true, false, false},
		{"ws", "", true, false, false},
		{"wsmux", "", true, false, false},
		{"wss", "", true, false, false},
		{"wssmux", "", true, false, false},
		{"game-udp", "", false, true, false},
		{"gre", "tcp", false, false, false},
		{"gre", "pck", false, false, true},
		{"gre", "wireguard", false, false, true},
		{"game-fec", "tcp", false, true, false},
		{"tcp", "", true, false, true},
		{"wireguard", "", false, false, true},
		{"pck", "", false, false, true},
		{"gre", "", false, true, false},
	} {
		for _, write := range []struct {
			name string
			fn   func(*catalog.Store, *catalog.TunnelConfig) error
		}{{"create", Create}, {"save", Save}, {"import", Import}} {
			st, err := catalog.LoadStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			tc := iranTunnel(item.method, "203.0.113.1")
			tc.Name, tc.DirectL4, tc.NoInterface, tc.Reverse, tc.BackupMethod = "ir-test", item.directL4, item.zero, item.reverse, item.backup
			if err := write.fn(st, &tc); err == nil || len(st.Tunnels) > 0 {
				t.Errorf("%s accepted %+v", write.name, item)
			}
		}
	}
}

func TestRestorePreservesLegacyDirectDirection(t *testing.T) {
	stubRunner(t)
	dir := t.TempDir()
	a := iranTunnel("tcp", "203.0.113.5")
	a.Name, a.DirectL4 = "ir-tcp", true
	b := iranTunnel("game-fec", "203.0.113.6")
	b.Name, b.NoInterface = "ir-game", true
	raw, err := json.Marshal(BackupFile{Format: BackupFormatV2, Tunnels: []catalog.TunnelConfig{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := RestoreBackup(dir, raw, false)
	if err != nil || len(res.Created) != 2 || len(res.Failed) != 0 {
		t.Fatalf("restore: %+v %v", res, err)
	}
	if len(res.Warnings) != 2 || strings.Count(strings.Join(res.Warnings, " "), "Legacy Direct L4") != 2 {
		t.Errorf("missing warnings: %v", res.Warnings)
	}
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range res.Created {
		tc, ok := st.Find(name)
		if !ok || tc.Reverse || !tc.InterfaceLess() || IsPassivePeer(tc) {
			t.Fatalf("restored direction changed for %s", name)
		}
		if err := Save(st, &tc); err != nil {
			t.Fatal(err)
		}
		tc.BackupMethod = "tcpmux"
		if err := Save(st, &tc); err == nil {
			t.Errorf("accepted new direct L4 backup for %s", name)
		}
	}
}

func TestBackupCannotSwitchToDirectL4(t *testing.T) {
	tc := iranTunnel("gre", "203.0.113.1")
	tc.BackupMethod = "tcp"
	if _, err := BackupConfig(tc); err == nil || !strings.Contains(err.Error(), "must carry packets") {
		t.Fatalf("unexpected failover validation: %v", err)
	}
}

func TestBackupPreservesInterfaceLessDirection(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, primary := range []string{"game-fec", "tcp"} {
			tc := iranTunnel(primary, "203.0.113.1")
			tc.Reverse = !legacy
			if primary == "tcp" {
				tc.DirectL4, tc.BackupMethod = legacy, "game-fec"
			} else {
				tc.NoInterface, tc.BackupMethod = true, "tcp"
			}
			if err := Normalize(&tc, nil); err != nil {
				t.Fatal(err)
			}
			for _, side := range []catalog.TunnelConfig{tc, catalog.PeerConfig(tc)} {
				b, err := BackupConfig(side)
				if err != nil {
					t.Fatal(err)
				}
				if !b.InterfaceLess() || b.LegacyDirectL4() != legacy || IsPassivePeer(b) != IsPassivePeer(side) {
					t.Errorf("changed direction for %s on %s, legacy=%t, backup reverse=%t", primary, side.Role, legacy, b.Reverse)
				}
			}
		}
	}
}
