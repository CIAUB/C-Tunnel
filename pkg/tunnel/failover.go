package tunnel

import (
	"bytes"
	"ctunnel/pkg/atomicfile"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ctunnel/pkg/catalog"
)

// FailoverDir holds the selected runtime path independently of the configuration.
var FailoverDir = "/etc/ctunnel/failover"

// Selection identifies a configured endpoint pair and transport on both peers.
type Selection struct {
	Path   int
	Backup bool
}

// ActiveSelection also reads the marker used before multi-address support.
func ActiveSelection(name string) Selection {
	if !validName(name) {
		return Selection{}
	}
	b, err := os.ReadFile(filepath.Join(FailoverDir, name))
	if err != nil {
		return Selection{}
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 || (fields[0] != "backup" && fields[0] != "primary") {
		return Selection{}
	}
	s := Selection{Backup: fields[0] == "backup"}
	if len(fields) == 2 {
		n, err := strconv.Atoi(fields[1])
		if err == nil && n >= 0 {
			s.Path = n
		}
	}
	return s
}

func OnBackup(name string) bool { return ActiveSelection(name).Backup }

func setOnBackup(name string, backup bool) error {
	return writeSelection(name, Selection{Backup: backup})
}

func writeSelection(name string, s Selection) error {
	if !validName(name) {
		return fmt.Errorf("invalid tunnel name %q", name)
	}
	p := filepath.Join(FailoverDir, name)
	if s == (Selection{}) {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(FailoverDir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(FailoverDir, ".selection-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	method := "primary"
	if s.Backup {
		method = "backup"
	}
	_, err = fmt.Fprintf(f, "%s %d\n", method, s.Path)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return atomicfile.Replace(f.Name(), p)
}

// BackupConfig is tc as it runs on its backup method: the method's own port
// (BackupPort, or its default) and its default MTU. Both servers derive the
// same config, since the defaults follow the tunnel's index.
func BackupConfig(tc catalog.TunnelConfig) (catalog.TunnelConfig, error) {
	if tc.BackupMethod == "" {
		return tc, fmt.Errorf("%s has no backup method", tc.Name)
	}
	b := tc
	b.Method, b.Port, b.MTU = tc.BackupMethod, tc.BackupPort, 0
	b.BackupMethod, b.BackupPort = "", 0
	bm, ok := catalog.LookupMethod(b.Method)
	if !ok {
		return tc, fmt.Errorf("unknown backup method %q", b.Method)
	}
	// A zero-interface tunnel forwards ports directly and a TUN tunnel carries
	// packets between tunnel IPs; failover swaps the transport within the same mode.
	noIface := tc.InterfaceLess()
	bmCanNoIface := bm.L4() || bm.SupportsNoInterface()
	if noIface && !bmCanNoIface {
		return tc, fmt.Errorf("a zero-interface tunnel needs a layer-4 or zero-interface backup method")
	}
	if !noIface && bm.L4() {
		return tc, fmt.Errorf("%s forwards ports without a tunnel IP; the backup of a %s tunnel must carry packets too", bm.Name, tc.Method)
	}
	if bm.RequiresPinnedTLS() {
		if bm.Name == catalog.MethodAtlas {
			b.QUICCongestion, b.QUICObfuscate, b.FECMode = "", false, ""
		}
		if !tc.StreamTLS {
			return tc, fmt.Errorf("%s backup requires a primary method with a pinned TLS identity", bm.Name)
		}
		b.StreamPadding, b.StreamJitterMS, b.StreamEdge = 0, 0, ""
	}
	// Native L4 encodes Direct explicitly. Optional zero-interface methods
	// encode it with Reverse=false. Preserve the listener across that boundary.
	if noIface {
		b.Reverse = !tc.LegacyDirectL4()
		b.DirectL4 = bm.L4() && !b.Reverse
		b.NoInterface = bm.SupportsNoInterface()
	}
	if !b.SupportsAdaptiveFEC() {
		b.FECMode = ""
	}
	if b.Method != "faketcp" {
		b.FakeTCPHandshake, b.FakeTCPRSTGuard = false, nil
	}
	if err := Normalize(&b, nil); err != nil {
		return tc, fmt.Errorf("backup method %s: %w", tc.BackupMethod, err)
	}
	if tc.StreamTLS && IsPassivePeer(tc) != IsPassivePeer(b) {
		return tc, fmt.Errorf("protected stream backup cannot change which peer listens")
	}
	return b, nil
}

// ConfigForSelection resolves both halves from the original configured pair.
func ConfigForSelection(tc catalog.TunnelConfig, selection Selection) (catalog.TunnelConfig, error) {
	if selection.Path < 0 || selection.Path >= tc.PathCount() {
		return tc, fmt.Errorf("path %d is out of range", selection.Path)
	}
	next := tc
	if selection.Backup {
		var err error
		next, err = BackupConfig(tc)
		if err != nil {
			return tc, err
		}
	}
	next.LocalIP, next.RemoteIP = tc.PathIPs(selection.Path)
	return next, nil
}

// Effective is the config the tunnel runs with now.
func Effective(tc catalog.TunnelConfig) catalog.TunnelConfig {
	if tc.BackupMethod == "" && tc.PathCount() == 1 {
		return tc
	}
	s := ActiveSelection(tc.Name)
	if tc.BackupMethod == "" {
		s.Backup = false
	}
	if next, err := ConfigForSelection(tc, s); err == nil {
		return next
	}
	return tc
}

func SwitchMethod(storeDir string, tc catalog.TunnelConfig, backup bool) error {
	if tc.BackupMethod == "" {
		return fmt.Errorf("%s has no backup method", tc.Name)
	}
	s := ActiveSelection(tc.Name)
	s.Backup = backup
	return SwitchPath(storeDir, tc, s)
}

// SwitchPath stops the old unit before replacing the env read by ExecStopPost.
// A failed activation restores the previous selection, env, and running unit.
func SwitchPath(storeDir string, tc catalog.TunnelConfig, target Selection) error {
	return switchPath(storeDir, tc, target, false)
}

// SwitchEnabledPath rechecks operator changes after potentially slow peer probes.
func SwitchEnabledPath(storeDir string, tc catalog.TunnelConfig, target Selection) error {
	return switchPath(storeDir, tc, target, true)
}

func switchPath(storeDir string, tc catalog.TunnelConfig, target Selection, automatic bool) error {
	unlock, err := lockConfigChange(storeDir, tc.Name)
	if err != nil {
		return err
	}
	defer unlock()
	store, err := catalog.LoadStore(storeDir)
	if err != nil {
		return err
	}
	actual, ok := store.Find(tc.Name)
	stored, _ := json.Marshal(actual)
	expected, err := json.Marshal(tc)
	if !ok || err != nil || !bytes.Equal(stored, expected) {
		return fmt.Errorf("%s configuration changed during path selection", tc.Name)
	}
	if automatic {
		out, _ := Run("systemctl", "is-enabled", Unit(tc))
		if strings.TrimSpace(out) != "enabled" {
			return fmt.Errorf("%s is no longer enabled", tc.Name)
		}
	}
	next, err := ConfigForSelection(tc, target)
	if err != nil {
		return err
	}
	current := ActiveSelection(tc.Name)
	if target == current {
		return nil
	}
	prev := Effective(tc)
	if err := Stop(prev); err != nil {
		return fmt.Errorf("stop %s: %w", prev.Method, err)
	}
	restore := func(cause error) error {
		if err := writeSelection(tc.Name, current); err != nil {
			return errors.Join(cause, err)
		}
		if err := WriteEnv(storeDir, prev); err != nil {
			return errors.Join(cause, err)
		}
		return errors.Join(cause, Apply(prev))
	}
	if err := kernelDown(tc.Name); err != nil {
		return restore(err)
	}
	if err := WriteEnv(storeDir, next); err != nil {
		return restore(err)
	}
	if err := writeSelection(tc.Name, target); err != nil {
		return restore(err)
	}
	if err := Apply(next); err != nil {
		if stopErr := Stop(next); stopErr != nil {
			return errors.Join(err, stopErr)
		}
		if downErr := kernelDown(tc.Name); downErr != nil {
			return errors.Join(err, downErr)
		}
		return restore(err)
	}
	return nil
}

// This is distinct from the kernel helper's up/down lock: restarting the
// service invokes that helper while the configuration transition is held.
func lockConfigChange(storeDir, name string) (func(), error) {
	if !validName(name) {
		return nil, fmt.Errorf("invalid tunnel name %q", name)
	}
	dir := EnvDir(storeDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return lockFile(filepath.Join(dir, "."+name+".change.lock"))
}
