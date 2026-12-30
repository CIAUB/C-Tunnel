// Package agent is the background service (ctunnel agent) that runs on both
// servers next to the tunnels: it serves the tunnel benchmark responder, relays
// Telegram traffic from Iran servers through Kharej servers, sends Telegram
// alerts, and switches tunnels with a backup method when both passive and
// active data probes confirm the primary is down.
package agent

import (
	"context"
	"log"
	"net"
	"reflect"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/fleetupdate"
	"ctunnel/pkg/notify"
	"ctunnel/pkg/speedtest"
	"ctunnel/pkg/tgrelay"
	"ctunnel/pkg/tunlisten"
	"ctunnel/pkg/tunnel"
)

// BenchPort is where the benchmark responder listens, on the tunnel IPs and
// 127.0.0.1 only.
const BenchPort = 7719

const (
	checkEvery = 5 * time.Second
	downAfter  = 45 * time.Second
	settle     = 40 * time.Second
	retryEvery = time.Hour
)

// Monitor decides failover switches. Its hooks are replaced in tests.
type Monitor struct {
	StoreDir string
	Now      func() time.Time
	Probe    func(ip string) bool
	// ActiveProbe sends a real test payload through the tunnel before
	// declaring it down, so an idle tunnel is not mistaken for a broken one.
	ActiveProbe  func(tc catalog.TunnelConfig) bool
	Links        func(name string) int
	Enabled      func(tc catalog.TunnelConfig) bool
	OnBackup     func(name string) bool
	Switch       func(storeDir string, tc catalog.TunnelConfig, backup bool) error
	Switched     func(tc catalog.TunnelConfig, backup bool, why string)
	QuotaReached func(tc catalog.TunnelConfig, usedBytes, limitBytes uint64)
	Traffic      func(name string) (rx, tx uint64)
	ApplyProfile func(storeDir string, tc catalog.TunnelConfig, tier string) error
	CanHyper     func() bool

	paths          *pathHub
	selection      func(string) tunnel.Selection
	change         func(string, catalog.TunnelConfig, tunnel.Selection) error
	ready          func(catalog.TunnelConfig) bool
	measure        func(catalog.TunnelConfig) tunnel.PingResult
	switchedMu     sync.Mutex
	peerOK         func(catalog.TunnelConfig) bool
	state          map[string]*watch
	autoState      map[string]*autoWatch
	lastCheckpoint time.Time
}

type watch struct {
	unreadySince                   time.Time
	fallbackCursor                 int
	healthySince                   time.Time
	fallback                       bool
	bad                            map[tunnel.Selection]time.Time
	baseline                       float64
	measured                       tunnel.Selection
	badSamples                     int
	retrying                       bool
	config                         catalog.TunnelConfig
	lastOK, lastSwitch, lastChoice time.Time
	lastRetry                      time.Time
	want                           tunnel.Selection
	contender, votes               int
	tried                          map[tunnel.Selection]bool
}

func NewMonitor(storeDir string) *Monitor {
	return &Monitor{
		StoreDir:    storeDir,
		paths:       newPathHub(BenchPort),
		selection:   tunnel.ActiveSelection,
		change:      tunnel.SwitchEnabledPath,
		ready:       tunnel.FailoverReady,
		measure:     tunnel.MeasureFailover,
		Now:         time.Now,
		Probe:       ping,
		ActiveProbe: tunnel.ProbeAlive,
		Links:       tunnel.L4Links,
		Enabled:     enabled,
		OnBackup:    tunnel.OnBackup,
		Switch:      tunnel.SwitchMethod,
		state:       map[string]*watch{},
	}
}

func ping(ip string) bool {
	_, err := tunnel.Run("ping", "-c", "1", "-W", "1", "-q", ip)
	return err == nil
}

func enabled(tc catalog.TunnelConfig) bool {
	out, _ := tunnel.Run("systemctl", "is-enabled", tunnel.Unit(tc))
	return strings.TrimSpace(out) == "enabled"
}

// Check refreshes the control allowlist before testing the configured paths.
func (m *Monitor) Check() {
	st, err := catalog.LoadStore(m.StoreDir)
	if err != nil {
		return
	}
	now := m.Now()
	var enabled []catalog.TunnelConfig
	seen := map[string]bool{}
	for _, tc := range st.Tunnels {
		if (tc.BackupMethod == "" && tc.PathCount() <= 1) || (!tc.InterfaceLess() && tc.TunRemote4 == "") || !m.Enabled(tc) {
			continue
		}
		seen[tc.Name] = true
		enabled = append(enabled, tc)
		if w := m.state[tc.Name]; w == nil || !reflect.DeepEqual(w.config, tc) {
			m.state[tc.Name] = &watch{config: tc, lastOK: now, lastRetry: now, bad: map[tunnel.Selection]time.Time{}, want: m.current(tc.Name), tried: map[tunnel.Selection]bool{}}
		}
	}
	for n := range m.state {
		if !seen[n] {
			delete(m.state, n)
		}
	}
	if m.paths != nil {
		if portNeeded(st.Tunnels, m.paths.port) {
			m.paths.refresh(nil)
		} else {
			m.paths.refresh(enabled)
		}
	}
	var wg sync.WaitGroup
	limit := make(chan struct{}, 8)
	for _, tc := range enabled {
		w := m.state[tc.Name]
		limit <- struct{}{}
		wg.Go(func() { defer func() { <-limit }(); m.checkPaths(tc, w) })
	}
	wg.Wait()
	m.CheckQuotas()
	m.CheckAutoProfiles()
}

// CheckQuotas checkpoints tunnel traffic periodically and automatically stops
// any tunnel that reached its configured QuotaGB (unless manually overridden).
func (m *Monitor) CheckQuotas() {
	st, err := catalog.LoadStore(m.StoreDir)
	if err != nil {
		return
	}
	now := m.Now()
	doCheckpoint := now.Sub(m.lastCheckpoint) >= 30*time.Second
	if doCheckpoint {
		m.lastCheckpoint = now
	}
	for _, tc := range st.Tunnels {
		if doCheckpoint {
			_ = tunnel.CheckpointTraffic(tc.Name)
		}
		if tc.QuotaGB <= 0 || tc.QuotaOverride || tc.QuotaStopped {
			continue
		}
		tripped, used, limit, err := tunnel.EnforceQuota(st, tc.Name)
		if err != nil {
			log.Printf("%s: quota enforcement error: %v", tc.Name, err)
		}
		if tripped {
			log.Printf("%s: traffic quota reached (%d / %d bytes); tunnel stopped", tc.Name, used, limit)
			if m.QuotaReached != nil {
				m.QuotaReached(tc, used, limit)
			}
		}
	}
}

func layer4(method string) bool {
	m, ok := catalog.LookupMethod(method)
	return ok && m.L4()
}

func (m *Monitor) alive(tc catalog.TunnelConfig, l4 bool) bool {
	if l4 {
		return m.Links(tc.Name) > 0
	}
	return m.Probe(tc.TunRemote4)
}

// Run serves the benchmark responder, the Telegram relay for Iran peers,
// Telegram alerts, and failover checks until ctx ends.
func Run(ctx context.Context, storeDir string) {
	go func() {
		err := tunlisten.ServeAll(ctx, BenchPort, func() []string { return tunlisten.TunnelIPs(storeDir) }, func(lctx context.Context, ln net.Listener) {
			_, stop := speedtest.ServeListener(ln)
			<-lctx.Done()
			stop()
		})
		if err != nil {
			log.Printf("benchmark responder: %v", err)
		}
	}()
	go tgrelay.ServeTunnels(ctx, func() []tgrelay.Tunnel { return relayTunnels(storeDir) })
	go func() {
		if err := fleetupdate.ServeAgent(ctx, storeDir); err != nil {
			log.Printf("fleet update responder: %v", err)
		}
	}()

	m := NewMonitor(storeDir)
	defer m.paths.refresh(nil)
	n := notify.New(storeDir, func(tc catalog.TunnelConfig) bool {
		return tunnel.VerifiedPeer(tc, tunnel.GetStatus(tc))
	}, enabled)
	n.LocalUp = func(tc catalog.TunnelConfig) bool { return tunnel.GetStatus(tc).Up() }
	m.Switched = n.Failover
	m.QuotaReached = n.QuotaAlert
	go n.Run(ctx)
	t := time.NewTicker(checkEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check()
		}
	}
}

func relayTunnels(storeDir string) []tgrelay.Tunnel {
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		return nil
	}
	var out []tgrelay.Tunnel
	for _, tc := range st.Tunnels {
		if tc.Role != "kharej" || tc.Token == "" {
			continue
		}
		if tc.InterfaceLess() {
			out = append(out, tgrelay.Tunnel{Name: tc.Name, BindIP: "127.0.0.1", Token: tc.Token})
			continue
		}
		local, _ := tc.InnerIPs()
		ip := net.ParseIP(strings.TrimSpace(local))
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		out = append(out, tgrelay.Tunnel{Name: tc.Name, BindIP: ip.String(), Token: tc.Token})
	}
	return out
}
