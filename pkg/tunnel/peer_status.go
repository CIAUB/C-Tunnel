package tunnel

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
)

// VerifiedPeer checks connectivity for an operator-facing status snapshot.
func VerifiedPeer(tc catalog.TunnelConfig, local Status) bool {
	if !local.Up() {
		return false
	}
	tc = Effective(tc)
	if tc.InterfaceLess() {
		sock := filepath.Join(L4Dir, Dev(tc.Name), "probe.sock")
		c, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			return false
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var reply struct {
			Verified bool `json:"peer_verified"`
		}
		return json.NewDecoder(c).Decode(&reply) == nil && reply.Verified
	}
	path, ok := peerPingPath(tc)
	if !ok || (path.multiLane && !path.routeMatches(tc)) {
		return false
	}
	_, err := Run("ping", path.family, "-n", "-I", path.bind, "-c", "1", "-w", "1", path.target)
	return err == nil && (!path.multiLane || path.routeMatches(tc))
}

type peerPath struct {
	family, source, target, bind string
	multiLane                    bool
}

func peerPingPath(tc catalog.TunnelConfig) (peerPath, bool) {
	path := peerPath{family: "-4", source: tc.TunLocal4, target: tc.TunRemote4, bind: Dev(tc.Name)}
	if tc.Method == "sit" || tc.Method == "ip6ip6" {
		path.family, path.source, path.target = "-6", tc.CarrierLocal6, tc.CarrierRemote6
	}
	dst := net.ParseIP(path.target)
	src := net.ParseIP(path.source)
	if dst == nil || (dst.To4() != nil) != (path.family == "-4") || !(dst.IsGlobalUnicast() || dst.IsLinkLocalUnicast()) || dst.Equal(src) {
		return path, false
	}
	path.target = dst.String()
	if src != nil {
		path.source = src.String()
	}
	// Reply traffic may enter a different lane than the outgoing probe.
	path.multiLane = tc.Lanes > 1 && (tc.Method == "gre" || tc.Method == "ip6gre" || tc.Method == "ecmp-lanes" || tc.Method == "xgre")
	if path.multiLane {
		if src == nil || src.To4() == nil || !(src.IsGlobalUnicast() || src.IsLinkLocalUnicast()) {
			return path, false
		}
		path.bind = path.source
	}
	return path, true
}

// Check before and after a source-bound probe in case the selected route changes.
func (p peerPath) routeMatches(tc catalog.TunnelConfig) bool {
	text, err := Run("ip", "-j", p.family, "route", "get", p.target, "from", p.source)
	var routes []struct{ Dst, From, Dev, Type string }
	if err != nil || json.Unmarshal([]byte(text), &routes) != nil || len(routes) != 1 {
		return false
	}
	r := routes[0]
	if r.Dst != p.target || r.From != p.source || (r.Type != "" && r.Type != "unicast") {
		return false
	}
	dev := Dev(tc.Name)
	if r.Dev == dev {
		return true
	}
	suffix, ok := strings.CutPrefix(r.Dev, dev+".")
	lane, err := strconv.Atoi(suffix)
	return p.multiLane && ok && err == nil && lane > 0 && lane < tc.Lanes && lane <= 15 && suffix == strconv.Itoa(lane)
}

// DisplayStatuses verifies peers concurrently after the batched local status read.
func DisplayStatuses(tcs []catalog.TunnelConfig) []Status {
	states := GetStatuses(tcs)
	VerifyPeers(tcs, states, func(i int, verified bool) { states[i].LinkUp = verified })
	return states
}

// VerifyPeers checks a snapshot with bounded concurrency, delivering each
// result as it arrives so large installations can publish incrementally.
func VerifyPeers(tcs []catalog.TunnelConfig, states []Status, record func(int, bool)) {
	var wg sync.WaitGroup
	limit := make(chan struct{}, 12)
	for i, tc := range tcs {
		local := states[i]
		if !local.Up() {
			continue
		}
		limit <- struct{}{}
		wg.Go(func() { defer func() { <-limit }(); record(i, VerifiedPeer(tc, local)) })
	}
	wg.Wait()
}
