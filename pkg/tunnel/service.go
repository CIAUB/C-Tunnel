package tunnel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/streamtls"
)

const KernelHelper = "/usr/local/lib/ctunnel/ctunnel-kernel"

var (
	ErrStreamPeerIdentityRequired = errors.New("import the listener's setup link to verify its fingerprint before starting")
	errStreamProtectionDowngrade  = errors.New("cannot replace a protected stream with an unprotected configuration; disable stream encryption in settings first")
)

// Run executes a system command and returns its combined output. Tests replace it.
var Run = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Unit is the systemd unit that runs a tunnel: a oneshot for kernel tunnels,
// a long-running engine process for userspace or carrier ones.
func Unit(tc catalog.TunnelConfig) string {
	tc = Effective(tc)
	if m, ok := catalog.LookupMethod(tc.Method); ok && (m.Userspace || ((tc.Reverse || tc.Carrier) && m.Name != "wireguard")) {
		return "ctunnel-engine@" + tc.Name + ".service"
	}
	return "ctunnel@" + tc.Name + ".service"
}

func otherUnit(tc catalog.TunnelConfig) string {
	if strings.HasPrefix(Unit(tc), "ctunnel-engine@") {
		return "ctunnel@" + tc.Name + ".service"
	}
	return "ctunnel-engine@" + tc.Name + ".service"
}

func systemctl(args ...string) error {
	out, err := Run("systemctl", args...)
	if err != nil {
		if out == "" {
			out = err.Error()
		}
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), out)
	}
	return nil
}

// Save normalizes tc against the store, then persists it to state.json and its env file.
// An existing instance is stopped before its env file is replaced.
func Save(st *catalog.Store, tc *catalog.TunnelConfig) error {
	return save(st, tc, false)
}

func save(st *catalog.Store, tc *catalog.TunnelConfig, restoring bool) error {
	name := SanitizeName(tc.Name)
	if !restoring {
		old, _ := st.Find(name)
		if err := validateSelection(*tc, old); err != nil {
			return err
		}
	}
	var others []catalog.TunnelConfig
	for _, t := range st.Tunnels {
		if t.Name != name {
			others = append(others, t)
		}
	}
	if err := Normalize(tc, others); err != nil {
		return err
	}
	unlock, err := lockConfigChange(st.Dir, tc.Name)
	if err != nil {
		return err
	}
	defer unlock()
	if tc.StreamTLS && IsPassivePeer(*tc) {
		if restoring {
			if err := checkRestoreIdentity(st.Dir, *tc); err != nil {
				return err
			}
		} else {
			pin, err := streamtls.EnsureIdentity(streamtls.IdentityPath(st.Dir))
			if err != nil {
				return fmt.Errorf("prepare listener identity: %w", err)
			}
			tc.StreamPin = pin
		}
	}
	// Stop the old service before replacing its env file. systemd reads that file
	// from ExecStop/ExecStopPost, so a rewrite first would tear down the new config
	// and leave old xfrm, L2TP or FOU state behind.
	if old, exists := st.Find(tc.Name); exists {
		if err := Stop(old); err != nil {
			return fmt.Errorf("stop existing tunnel: %w", err)
		}
		if err := kernelDown(old.Name); err != nil {
			return err
		}
	}
	// An edit starts again on the primary method.
	if err := setOnBackup(tc.Name, false); err != nil {
		return err
	}
	if err := WriteEnv(st.Dir, *tc); err != nil {
		return err
	}
	return st.Upsert(*tc)
}

// Create saves a new tunnel; it fails if the name is taken, if the method is
// deprecated (legacy), or if reverse frp+ is requested on a method that does
// not support it. Existing legacy tunnels remain fully manageable via Save.
func Create(st *catalog.Store, tc *catalog.TunnelConfig) error {
	tc.Name = SanitizeName(tc.Name)
	if _, exists := st.Find(tc.Name); exists && tc.Name != "" {
		return fmt.Errorf("a tunnel named %q already exists", tc.Name)
	}
	return Save(st, tc)
}

// UpdateProfile changes only the performance profile (auto / eco / turbo / hyper) of
// an existing tunnel and persists it. The caller should run Apply(updated).
func UpdateProfile(st *catalog.Store, name, profile string) (catalog.TunnelConfig, error) {
	tc, ok := st.Find(name)
	if !ok {
		return catalog.TunnelConfig{}, fmt.Errorf("tunnel %q not found", name)
	}
	prof, ok := catalog.NormalizeProfile(profile)
	if !ok {
		return catalog.TunnelConfig{}, fmt.Errorf("unknown performance profile %q (use auto, eco, turbo, or hyper)", profile)
	}
	tc.Profile = prof
	if prof != catalog.ProfileAuto {
		ClearLiveProfile(tc.Name)
	}
	if err := Save(st, &tc); err != nil {
		return catalog.TunnelConfig{}, err
	}
	return tc, nil
}

// Import saves a tunnel decoded from the other server's setup link. An existing
// tunnel with the same name is replaced only if it points at the same server.
// For Layer-4 tunnels (which do not use tunnel IPv4 subnets on the wire), any
// local index or name collision with a different peer is resolved automatically.
func Import(st *catalog.Store, tc *catalog.TunnelConfig) error {
	_, err := ImportForApply(st, tc)
	return err
}

// ImportForApply reports whether an existing tunnel accepted a live edit.
// Callers starting the imported tunnel must skip Apply in that case.
func ImportForApply(st *catalog.Store, tc *catalog.TunnelConfig) (bool, error) {
	tc.Name = SanitizeName(MirrorName(tc.Name, tc.Role))
	if strings.TrimSpace(tc.LocalIP) == "" || tc.LocalIP == "0.0.0.0" || tc.LocalIP == "::" {
		if ip := detectLocalIP(*tc); ip != "" {
			tc.LocalIP = ip
		}
	}
	isL4 := tc.InterfaceLess()
	if old, exists := st.Find(tc.Name); exists {
		if old.RemoteIP == tc.RemoteIP {
			// Kharej links omit forward rules, which are managed locally on Iran.
			if old.Role == "iran" && tc.Role == "iran" && tc.Ports == nil {
				tc.Ports = append([]string(nil), old.Ports...)
			}
			if old.StreamTLS && !tc.StreamTLS {
				return false, errStreamProtectionDowngrade
			}
		} else if isL4 {
			tc.Name = "" // DefaultName will pick a unique kh-t<N> name below
		} else {
			return false, fmt.Errorf("a tunnel named %q to %s already exists; import it under another name", tc.Name, old.RemoteIP)
		}
	}
	if isL4 {
		var others []catalog.TunnelConfig
		for _, o := range st.Tunnels {
			if o.Name != tc.Name {
				others = append(others, o)
			}
		}
		indexTaken := false
		for _, o := range others {
			if o.Index == tc.Index {
				indexTaken = true
				break
			}
		}
		if indexTaken && tc.Index > 0 && tc.BackupMethod != "" && tc.BackupPort == 0 {
			// Legacy links derived both ports from the sender's index.
			backup, err := BackupConfig(*tc)
			if err != nil {
				return false, err
			}
			tc.BackupPort = backup.Port
		}
		if indexTaken || tc.Index <= 0 {
			if next := NextIndex(others); next > 0 {
				tc.Index = next
				tc.TunLocal4 = ""
				tc.TunRemote4 = ""
			}
		}
		if tc.Name == "" {
			tc.Name = DefaultName(*tc, others)
		}
	}
	if handled, running, err := tryUpdateRealClientIP(st, tc); handled {
		return running, err
	}
	return false, Save(st, tc)
}

func detectLocalIP(tc catalog.TunnelConfig) string {
	netw, target := "udp4", "8.8.8.8:80"
	m, _ := catalog.LookupMethod(tc.Method)
	peer := net.ParseIP(tc.RemoteIP)
	if m.IPv6Underlay || tc.LocalIP == "::" || (peer != nil && peer.To4() == nil) {
		netw, target = "udp6", "[2001:4860:4860::8888]:80"
	}
	if peer != nil && !peer.IsUnspecified() {
		target = net.JoinHostPort(peer.String(), "80")
	}
	c, err := net.DialTimeout(netw, target, 600*time.Millisecond)
	if err != nil {
		return ""
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}

// Apply (re)starts the tunnel and enables it at boot.
func Apply(tc catalog.TunnelConfig) error {
	if tc.StreamTLS && !IsPassivePeer(tc) && !streamtls.ValidPin(tc.StreamPin) {
		return ErrStreamPeerIdentityRequired
	}
	other := otherUnit(tc)
	if err := systemctl("disable", "--now", other); err != nil && unitActive(other) {
		return fmt.Errorf("cannot stop old unit %s: %w", other, err)
	}
	if err := systemctl("enable", Unit(tc)); err != nil {
		return err
	}
	return systemctl("restart", Unit(tc))
}

func unitActive(unit string) bool {
	_, err := Run("systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// Remove stops the tunnel, tears down its interfaces and deletes its config.
// Stop stops a tunnel and keeps it stopped across reboots; Apply starts it again.
func Stop(tc catalog.TunnelConfig) error {
	_ = systemctl("disable", "--now", otherUnit(tc))
	_ = systemctl("disable", "--now", Unit(tc))
	if unitActive(Unit(tc)) || unitActive(otherUnit(tc)) {
		return errors.New("tunnel service is still active")
	}
	return nil
}

// Logs returns the last n journal lines of the tunnel's service.
func Logs(tc catalog.TunnelConfig, n int) string {
	out, _ := Run("journalctl", "-u", Unit(tc), "-n", fmt.Sprint(n), "--no-pager", "-o", "short-iso")
	return out
}

// Since returns when the tunnel's service last started, or "" if it is not running.
func Since(tc catalog.TunnelConfig) string {
	out, _ := Run("systemctl", "show", "-p", "ActiveEnterTimestamp", "--value", Unit(tc))
	return strings.TrimSpace(out)
}

func Remove(st *catalog.Store, name string) error {
	unlock, err := lockConfigChange(st.Dir, name)
	if err != nil {
		return err
	}
	defer unlock()
	tc, ok := st.Find(name)
	if !ok {
		return fmt.Errorf("tunnel %q not found", name)
	}
	if err := Stop(tc); err != nil {
		return fmt.Errorf("stop %s: %w", name, err)
	}
	// systemctl does not fail when ExecStop fails, so verify the helper directly.
	// Keep state and env if teardown fails: deleting them would leave untraceable
	// interfaces, routes and firewall rules behind.
	if err := kernelDown(name); err != nil {
		return err
	}
	rx, tx := TrafficTotal(name)
	st.ArchivedRx += rx
	st.ArchivedTx += tx
	if err := st.Delete(name); err != nil {
		return err
	}
	_ = os.Remove(EnvPath(st.Dir, name))
	forgetTraffic(name)
	_ = setOnBackup(name, false)
	ClearLiveProfile(name)
	return nil
}

func kernelDown(name string) error {
	if _, err := os.Stat(KernelHelper); err != nil {
		if _, ifErr := net.InterfaceByName(Dev(name)); ifErr == nil {
			return fmt.Errorf("kernel helper is missing; cannot tear down %s", Dev(name))
		}
		return nil
	}
	out, err := Run(KernelHelper, "down", name)
	if err == nil {
		return nil
	}
	if out == "" {
		out = err.Error()
	}
	return fmt.Errorf("tear down %s: %s", name, out)
}

type Status struct {
	AtlasUDPQueuedBytes uint64 `json:"atlas_udp_queued_bytes,omitempty"`
	AtlasBufferBytes    uint64 `json:"atlas_buffer_bytes,omitempty"`
	AtlasBufferLimit    uint64 `json:"atlas_buffer_limit,omitempty"`
	AtlasBufferPeak     uint64 `json:"atlas_buffer_peak,omitempty"`
	AtlasBackpressure   uint64 `json:"atlas_backpressure,omitempty"`
	AtlasMemoryLimit    uint64 `json:"atlas_memory_limit,omitempty"`
	AtlasPath           string `json:"atlas_path,omitempty"`
	AtlasSwitches       uint64 `json:"atlas_switches,omitempty"`
	Service             string `json:"service"` // systemd ActiveState: active, failed, inactive...
	// Method is the method running now: the backup one while failed over.
	Method         string `json:"active_method"`
	ActiveLocalIP  string `json:"active_local_ip,omitempty"`
	ActiveRemoteIP string `json:"active_remote_ip,omitempty"`
	ActivePort     int    `json:"active_port,omitempty"`
	OnBackup       bool   `json:"on_backup,omitempty"`
	LinkUp         bool   `json:"link_up"`
	RxBytes        uint64 `json:"rx_bytes"` // since the tunnel was created, across restarts and reboots
	TxBytes        uint64 `json:"tx_bytes"`
	TrafficKnown   bool   `json:"-"`
	TrafficUsable  bool   `json:"-"`
	// UptimeSec is known only when the running service has a valid start time.
	UptimeSec *uint64 `json:"uptime_sec,omitempty"`
}

// Up reports whether the service runs and the interface is up.
func (s Status) Up() bool { return s.Service == "active" && s.LinkUp }

// GetStatuses reads every tunnel's state with a single systemctl call, which
// the panel runs every few seconds; GetStatus would fork one per tunnel.
func GetStatuses(tcs []catalog.TunnelConfig) []Status {
	out := make([]Status, len(tcs))
	if len(tcs) == 0 {
		return out
	}
	args := []string{"is-active"}
	for _, tc := range tcs {
		args = append(args, Unit(tc))
	}
	// is-active exits non-zero when any unit is not active; the lines still come.
	text, _ := Run("systemctl", args...)
	lines := strings.Fields(text)
	for i, tc := range tcs {
		if len(lines) != len(tcs) {
			out[i] = GetStatus(tc)
			continue
		}
		out[i] = statusFor(tc, lines[i])
	}
	return out
}

func GetStatus(tc catalog.TunnelConfig) Status {
	state, _ := Run("systemctl", "is-active", Unit(tc))
	return statusFor(tc, state)
}

func statusFor(tc catalog.TunnelConfig, state string) Status {
	var s Status
	s.Service = state
	// is-active prints one word; anything else (no systemd, bus errors) is not a state.
	if s.Service = strings.TrimSpace(s.Service); s.Service == "" || len(s.Service) > 16 || strings.ContainsAny(s.Service, " \n") {
		s.Service = "unknown"
	}
	eff := Effective(tc)
	if eff.InterfaceLess() {
		// No interface: the link is up while the servers hold a connection.
		s.LinkUp = s.Service == "active" && L4Links(tc.Name) > 0
		if s.LinkUp && eff.Method == catalog.MethodAtlas {
			s.readAtlasStatus(tc.Name)
		}
	} else if ifc, err := net.InterfaceByName(Dev(tc.Name)); err == nil {
		s.LinkUp = ifc.Flags&net.FlagUp != 0
	}
	s.RxBytes, s.TxBytes, s.TrafficKnown, s.TrafficUsable = trafficReading(tc.Name)
	s.Method = eff.Method
	if tc.PathCount() > 1 || tc.BackupMethod != "" {
		s.ActiveLocalIP, s.ActiveRemoteIP, s.ActivePort = eff.LocalIP, eff.RemoteIP, eff.Port
	}
	s.OnBackup = tc.BackupMethod != "" && OnBackup(tc.Name)
	return s
}

// Optimize applies the kernel network tuning through the helper.
func Optimize() error {
	if _, err := os.Stat(KernelHelper); err != nil {
		return errors.New("kernel helper not installed; run install.sh")
	}
	out, err := Run(KernelHelper, "optimize")
	if err != nil {
		return fmt.Errorf("optimize: %s", out)
	}
	return nil
}
