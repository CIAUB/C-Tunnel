package tunnel

import (
	"encoding/json"
	"net"
	"path/filepath"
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
	ip := net.ParseIP(tc.TunRemote4)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return false
	}
	// Pin the probe to the device so a route on another tunnel cannot confirm this one.
	_, err := Run("ping", "-4", "-n", "-I", Dev(tc.Name), "-c", "1", "-w", "1", ip.String())
	return err == nil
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
