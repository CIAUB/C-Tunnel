package agent

import (
	"log"
	"math"
	"sort"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

func (m *Monitor) current(name string) tunnel.Selection {
	if m.selection != nil {
		return m.selection(name)
	}
	return tunnel.Selection{Backup: m.OnBackup(name)}
}

// Start the listening side first. Packet tunnels without a passive side use
// Iran first. The election uses the original roles even when a backup reverses them.
func first(tc catalog.TunnelConfig) bool {
	if tunnel.IsPassivePeer(tc) {
		return true
	}
	return tc.Role == "iran" && !tunnel.IsPassivePeer(catalog.PeerConfig(tc))
}

func (m *Monitor) activate(tc catalog.TunnelConfig, w *watch, target tunnel.Selection, why string) {
	if m.Enabled != nil && !m.Enabled(tc) {
		return
	}
	before := m.current(tc.Name)
	var err error
	if m.change != nil {
		err = m.change(m.StoreDir, tc, target)
	} else {
		err = m.Switch(m.StoreDir, tc, target.Backup)
	}
	w.lastSwitch = m.Now()
	if err != nil {
		log.Printf("%s: failover failed: %v", tc.Name, err)
		return
	}
	method := tc.Method
	if target.Backup {
		method = tc.BackupMethod
	}
	log.Printf("%s: selected path %d, method %s (%s)", tc.Name, target.Path, method, why)
	if m.Switched != nil && before.Backup != target.Backup {
		m.switchedMu.Lock()
		defer m.switchedMu.Unlock()
		m.Switched(tc, target.Backup, why)
	}
}
func (m *Monitor) checkPaths(tc catalog.TunnelConfig, w *watch) {
	var reports []pathReport
	if m.paths != nil {
		reports = m.paths.sample(tc)
	}
	m.decide(tc, w, reports)
}
func (m *Monitor) decide(tc catalog.TunnelConfig, w *watch, reports []pathReport) {
	now := m.Now()
	active := m.current(tc.Name)
	var peer pathOffer
	heard := false
	for _, r := range reports {
		if r.heard {
			peer = r.peer
			heard = true
			break
		}
	}
	if !w.unreadySince.IsZero() && now.Sub(w.unreadySince) >= 2*downAfter {
		heard = false
	}
	var alive bool
	if m.measure != nil {
		alive = w.quality(active, m.measure(tc))
	} else if m.peerOK != nil {
		alive = m.peerOK(tc)
	} else {
		alive = m.alive(tc, tc.InterfaceLess())
		if !alive && m.ActiveProbe != nil {
			alive = m.ActiveProbe(tc)
		}
	}
	if m.paths != nil {
		defer func() {
			cur := m.current(tc.Name)
			ready := (cur == active && alive) || m.ready == nil || m.ready(tc)
			if ready {
				w.unreadySince = time.Time{}
			} else {
				if w.unreadySince.IsZero() {
					w.unreadySince = now
				}
				if now.Sub(w.unreadySince) >= 2*downAfter {
					m.paths.withdraw(tc.Name)
					return
				}
			}
			m.paths.publish(tc.Name, pathOffer{cur, w.want, alive && cur == active, ready})
		}()
	}
	healthy := alive && (!heard || (peer.Active == active && peer.Healthy))
	if healthy {
		if now.Sub(w.lastSwitch) >= downAfter {
			w.retrying = false
		}
		w.lastOK = now
		if w.healthySince.IsZero() {
			w.healthySince = now
		}
		if now.Sub(w.healthySince) >= downAfter {
			clear(w.tried)
			w.fallback = false
		}
	} else {
		w.healthySince = time.Time{}
	}
	leader := first(tc)
	if !heard {
		// Without control, each role can independently find its peer. The slow
		// side holds one choice for an entire sweep of the fast side plus overlap.
		// Neither side relies on UTC or on matching the other's restart time.
		w.want = active
		if leader && active.Backup && now.Sub(w.lastOK) < 30*time.Second && m.retryPrimary(w, now) {
			w.retrying = true
			w.want = tunnel.Selection{Path: active.Path}
			m.activate(tc, w, w.want, "retry primary")
			return
		}
		if healthy {
			if leader && now.Sub(w.lastSwitch) >= 2*settle {
				if p, ok := w.preferred(active, reports, now); ok {
					w.want = tunnel.Selection{Path: p, Backup: active.Backup}
					m.activate(tc, w, w.want, "sustained improvement on configured path")
				}
			}
			return
		}
		if now.Sub(w.lastOK) < downAfter {
			return
		}
		if w.retrying && !active.Backup && now.Sub(w.lastSwitch) >= downAfter+2*checkEvery {
			w.retrying = false
			w.want = tunnel.Selection{Path: active.Path, Backup: true}
			m.activate(tc, w, w.want, "primary retry failed")
			return
		}
		total := tc.PathCount()
		if tc.BackupMethod != "" {
			total *= 2
		}
		dwell := settle
		if leader {
			dwell = dwell*time.Duration(total+1) + downAfter
		}
		if now.Sub(w.lastSwitch) < dwell {
			return
		}
		i := active.Path
		if active.Backup {
			i += tc.PathCount()
		}
		if w.fallback {
			i = w.fallbackCursor
		}
		i = (i + 1) % total
		w.want = tunnel.Selection{Path: i % tc.PathCount(), Backup: i >= tc.PathCount()}
		if leader && !w.fallback && tc.PathCount() > 1 {
			w.tried[active] = true
			w.want = nextWorking(tc, active, reports, w.tried)
		}
		w.fallbackCursor = w.want.Path
		if w.want.Backup {
			w.fallbackCursor += tc.PathCount()
		}
		w.fallback = true
		m.activate(tc, w, w.want, "peer unavailable")
		return
	}
	if !leader {
		w.want = peer.Want
	} else {
		if w.want == active {
			if now.Sub(w.lastSwitch) >= settle {
				switch {
				case !healthy && now.Sub(w.lastOK) >= downAfter:
					w.tried[active] = true
					if w.bad != nil {
						w.bad[active] = now.Add(10 * time.Minute)
					}
					w.want = nextWorking(tc, active, reports, w.tried)
				case healthy && active.Backup && m.retryPrimary(w, now):
					w.want = tunnel.Selection{Path: active.Path}
				case healthy && now.Sub(w.lastSwitch) >= 2*settle:
					if p, ok := w.preferred(active, reports, now); ok {
						w.want = tunnel.Selection{Path: p, Backup: active.Backup}
					}
				default:
					w.votes = 0
				}
				if w.want != active {
					w.lastChoice = now
					w.votes = 0
				}
			}
		} else if now.Sub(w.lastChoice) >= 2*downAfter {
			// A candidate whose listener never bound must not block future attempts.
			w.tried[w.want] = true
			w.tried[active] = true
			w.want = nextWorking(tc, active, reports, w.tried)
			w.lastChoice = now
		}
	}
	if w.want == active {
		return
	}
	next, err := tunnel.ConfigForSelection(tc, w.want)
	if err != nil {
		return
	}
	if !first(next) && !(peer.Active == w.want && peer.Ready) {
		return
	}
	if now.Sub(w.lastSwitch) < checkEvery {
		return
	}
	m.activate(tc, w, w.want, "coordinated peer selection")
}

func (m *Monitor) retryPrimary(w *watch, now time.Time) bool {
	if now.Sub(w.lastRetry) < retryEvery || now.Sub(w.lastSwitch) < settle {
		return false
	}
	w.lastRetry = now
	return true
}

func betterPath(current int, r []pathReport) (int, bool) {
	if current >= len(r) {
		return 0, false
	}
	best := current
	for i, p := range r {
		if p.health.Reachable && (!r[best].health.Reachable || p.health.Score < r[best].health.Score) {
			best = i
		}
	}
	if best == current {
		return 0, false
	}
	// Both an absolute and a relative margin suppress small oscillations.
	return best, !r[current].health.Reachable || r[current].health.Score-r[best].health.Score >= math.Max(12, r[current].health.Score*0.2)
}
func nextWorking(tc catalog.TunnelConfig, current tunnel.Selection, r []pathReport, tried map[tunnel.Selection]bool) tunnel.Selection {
	order := make([]int, tc.PathCount())
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a >= len(r) || b >= len(r) {
			return false
		}
		if r[a].health.Reachable != r[b].health.Reachable {
			return r[a].health.Reachable
		}
		return r[a].health.Score < r[b].health.Score
	})
	for pass := 0; pass < 2; pass++ {
		for _, backup := range []bool{current.Backup, !current.Backup} {
			if backup && tc.BackupMethod == "" {
				continue
			}
			for _, p := range order {
				s := tunnel.Selection{Path: p, Backup: backup}
				if s != current && !tried[s] {
					return s
				}
			}
		}
		clear(tried)
	}
	return current
}

func (w *watch) preferred(active tunnel.Selection, reports []pathReport, now time.Time) (int, bool) {
	p, ok := betterPath(active.Path, reports)
	if now.Before(w.bad[tunnel.Selection{Path: p, Backup: active.Backup}]) {
		ok = false
	}
	if !ok {
		w.votes = 0
		return 0, false
	}
	if w.contender != p {
		w.contender = p
		w.votes = 0
	}
	w.votes++
	if w.votes < 3 {
		return 0, false
	}
	w.votes = 0
	return p, true
}

func (w *watch) quality(active tunnel.Selection, s tunnel.PingResult) bool {
	if active != w.measured {
		w.measured = active
		w.baseline = 0
		w.badSamples = 0
	}
	if !s.OK {
		return false
	}
	slow := w.baseline > 0 && s.RTTMs > math.Max(2*w.baseline, w.baseline+150)
	if slow || s.LossPct >= 33 {
		w.badSamples++
		return w.badSamples < 3
	}
	w.badSamples = 0
	if s.RTTMs > 0 && (w.baseline == 0 || s.RTTMs < w.baseline) {
		w.baseline = s.RTTMs
	}
	return true
}
