package tunnel

import (
	"fmt"
	"strings"

	"ctunnel/pkg/catalog"
)

// Validate before Normalize: older links can omit Reverse, and normalization
// clears flags that are not applicable to a transport. Only backup restore may
// recreate a retired selection; regular edits can keep an existing one.
func validateSelection(tc, old catalog.TunnelConfig) error {
	m, ok := catalog.LookupMethod(tc.Method)
	if !ok {
		return fmt.Errorf("unknown method %q", tc.Method)
	}
	if tc.DirectL4 && (!m.L4() || tc.Reverse) {
		return fmt.Errorf("invalid Direct L4 settings for %s", m.Name)
	}
	if tc.NoInterface && !m.SupportsNoInterface() {
		return fmt.Errorf("%s does not support zero-interface mode", m.Name)
	}
	same := old.Method == m.Name
	reverse := tc.Reverse || (m.L4() && !tc.DirectL4)
	legacyDirect := tc.LegacyDirectL4()
	if old.LegacyDirectL4() || legacyDirect {
		if !same || !old.LegacyDirectL4() || !legacyDirect || old.Role != tc.Role || (tc.BackupMethod != "" && tc.BackupMethod != old.BackupMethod) {
			return fmt.Errorf("Legacy Direct L4 is restore-only; create a separate Reverse tunnel on both peers")
		}
	} else if !m.Available(reverse) && !(same && old.Reverse == reverse && old.NoInterface == tc.NoInterface) {
		return fmt.Errorf("%s is unavailable in this mode for new tunnels", m.Name)
	}
	if name := strings.TrimSpace(tc.BackupMethod); name != "" {
		bm, ok := catalog.LookupMethod(name)
		if !ok {
			return fmt.Errorf("unknown backup method %q", name)
		}
		unchanged := same && bm.Name == old.BackupMethod && reverse == old.Reverse && tc.NoInterface == old.NoInterface
		if !unchanged && !bm.Available(reverse) {
			return fmt.Errorf("backup method %s is unavailable in this mode", bm.Name)
		}
	}
	return nil
}
