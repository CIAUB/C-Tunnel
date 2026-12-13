package tunnel

import (
	"ctunnel/pkg/atomicfile"
	"ctunnel/pkg/catalog"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MeasureFailover tests the active data path. On a passive L4 client a fresh
// authenticated heartbeat gives liveness without providing an RTT measurement.
func MeasureFailover(tc catalog.TunnelConfig) PingResult {
	eff := Effective(tc)
	if !GetStatus(tc).Up() {
		return PingResult{LossPct: 100}
	}
	if eff.InterfaceLess() {
		var samples []float64
		verified := 0
		for range 3 {
			c, err := net.DialTimeout("unix", filepath.Join(L4Dir, Dev(tc.Name), "probe.sock"), 300*time.Millisecond)
			if err != nil {
				break
			}
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			var v struct {
				OK       bool
				RTTMs    float64 `json:"rtt_ms"`
				Verified bool    `json:"peer_verified"`
			}
			err = json.NewDecoder(c).Decode(&v)
			c.Close()
			if err == nil && v.Verified {
				verified++
				if v.OK && v.RTTMs > 0 {
					samples = append(samples, v.RTTMs)
				}
			}
		}
		rtt, jit := statsFloat(samples)
		return PingResult{OK: verified > 0, RTTMs: rtt, JitterMs: jit, LossPct: float64(3-verified) * 100 / 3, Probe: "l4-stream"}
	}
	return measurePeerPath(eff)
}

func measurePeerPath(tc catalog.TunnelConfig) PingResult {
	failed := PingResult{LossPct: 100}
	path, ok := peerPingPath(tc)
	if !ok {
		return failed
	}
	source := net.ParseIP(path.source)
	matches := source != nil && (source.IsGlobalUnicast() || source.IsLinkLocalUnicast()) && path.routeMatches(tc)
	if path.multiLane && !matches {
		return failed
	}
	if matches {
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: source}, Timeout: time.Second}
		rtt, jit, loss, ok := probeTCPEchoFrom(dialer, net.JoinHostPort(path.target, strconv.Itoa(agentBenchPort)), 3, time.Second)
		if ok && path.routeMatches(tc) {
			return PingResult{OK: true, RTTMs: rtt, JitterMs: jit, LossPct: loss, Probe: "tunnel-echo"}
		}
	}
	if path.multiLane && !path.routeMatches(tc) {
		return failed
	}
	result := pingResult([]string{path.family, "-n", "-I", path.bind, "-c", "3", "-i", "0.2", "-w", "2", "-q", path.target})
	if result.OK && path.multiLane && !path.routeMatches(tc) {
		return failed
	}
	return result
}

// EngineReadyDir contains the systemd invocation that opened the sockets and
// devices for each userspace tunnel. A marker left by a crashed process is
// ignored as soon as its service starts a new invocation.
var EngineReadyDir = "/run/ctunnel/ready"

func validInvocation(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// MarkEngineReady is called once all transport resources for this run exist.
func MarkEngineReady(name, id string) error {
	if id == "" {
		return nil
	} // launched outside systemd
	if !validName(name) || !validInvocation(id) {
		return fmt.Errorf("invalid engine readiness identity")
	}
	if err := os.MkdirAll(EngineReadyDir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(EngineReadyDir, ".ready-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(id + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return atomicfile.Replace(f.Name(), filepath.Join(EngineReadyDir, name))
}

// FailoverReady confirms that this invocation actually initialized its own
// transport. A kernel oneshot completes only after its setup helper succeeds.
func FailoverReady(tc catalog.TunnelConfig) bool {
	if !validName(tc.Name) {
		return false
	}
	unit := Unit(tc)
	if !strings.HasPrefix(unit, "ctunnel-engine@") {
		state, err := Run("systemctl", "is-active", unit)
		return err == nil && strings.TrimSpace(state) == "active"
	}
	b, err := os.ReadFile(filepath.Join(EngineReadyDir, tc.Name))
	if err != nil {
		return false
	}
	id := strings.TrimSpace(string(b))
	if !validInvocation(id) {
		return false
	}
	state, err := Run("systemctl", "show", "-p", "ActiveState", "-p", "InvocationID", unit)
	if err != nil {
		return false
	}
	active, current := false, false
	for _, s := range strings.Fields(state) {
		switch s {
		case "ActiveState=active":
			active = true
		case "InvocationID=" + id:
			current = true
		}
	}
	return active && current
}
