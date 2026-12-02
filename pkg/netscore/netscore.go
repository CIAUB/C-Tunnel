// Ported from BackPack by Amin Mohammadi (AminMGMT), AGPL-3.0:
// https://github.com/AminMGMT/BackPack — see NOTICE.

// Package netscore ranks peer addresses by latency, jitter and loss.
package netscore

import (
	"math"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// Health scoring for a multi-exit tunnel.
//
// A rotating endpoint list already fails over when a dial fails outright, but a
// route rarely dies cleanly — far more often it just gets worse: latency climbs,
// jitter sets in, a few percent of packets start dropping. None of that trips a
// failed dial, so without scoring the tunnel stays on a degrading exit until it
// finally breaks. This measures every exit and steers traffic to the healthiest.
//
// The score is the one a real-time link is felt through, not raw latency:
//
//	score = mean_rtt_ms + 2·jitter_ms + 20·loss_percent      (lower is better)
//
// Jitter and loss are weighted far above latency because a steady 90 ms exit
// beats a 60 ms one that stutters — a stutter is a lost frame, a spike in latency
// is not. It is the same weighting hydra proved on these routes.

// EndpointScore is one exit's measured health.
type EndpointScore struct {
	Addr      string
	RTTms     float64
	JitterMs  float64
	LossPct   float64
	Score     float64
	Reachable bool
}

// scoreWeights: jitter counts double, each percent of loss counts twenty times a
// millisecond of latency.
func computeScore(rttMs, jitterMs, lossPct float64) float64 {
	return rttMs + 2*jitterMs + 20*lossPct
}

var (
	// Linux `ping -q` summary: "rtt min/avg/max/mdev = 12.3/14.1/40.2/3.4 ms".
	reScoreRTT  = regexp.MustCompile(`=\s*[0-9.]+/([0-9.]+)/[0-9.]+/([0-9.]+)`)
	reScoreLoss = regexp.MustCompile(`([0-9.]+)% packet loss`)
)

// hostOf strips the port so ICMP has a bare host to ping; an address with no
// port is returned unchanged.
func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// parseScorePing pulls avg RTT, jitter (ping's mdev) and loss out of a ping
// summary. Split out from the exec so it can be tested without a network.
func parseScorePing(out string) EndpointScore {
	var s EndpointScore
	if m := reScoreLoss.FindStringSubmatch(out); m != nil {
		s.LossPct, _ = strconv.ParseFloat(m[1], 64)
	} else {
		s.LossPct = 100
	}
	if m := reScoreRTT.FindStringSubmatch(out); m != nil {
		s.RTTms, _ = strconv.ParseFloat(m[1], 64)
		s.JitterMs, _ = strconv.ParseFloat(m[2], 64)
		s.Reachable = true
	}
	s.Score = computeScore(s.RTTms, s.JitterMs, s.LossPct)
	return s
}

// ScoreEndpoint measures one exit with a short ICMP burst. An unreachable exit
// comes back with Reachable=false and a score that sorts it last.
func ScoreEndpoint(addr string, samples int) EndpointScore {
	if samples <= 0 {
		samples = 5
	}
	return scorePing(addr, []string{"-c", strconv.Itoa(samples), "-i", "0.2", "-W", "2", "-q", hostOf(addr)})
}

// ScorePair tests only the configured source and destination, including on multi-homed hosts.
func ScorePair(local, remote string) EndpointScore {
	if net.ParseIP(local) == nil || net.ParseIP(remote) == nil {
		return EndpointScore{LossPct: 100, Score: 1e9}
	}
	return scorePing(remote, []string{"-n", "-I", local, "-c", "3", "-i", "0.2", "-w", "2", "-q", remote})
}
func scorePing(addr string, args []string) EndpointScore {
	cmd := exec.Command("ping", args...)
	out, _ := cmd.CombinedOutput() // non-zero exit on loss is expected; parse anyway
	s := parseScorePing(string(out))
	s.Addr = addr
	if !s.Reachable {
		s.Score = 1e9 // last, but still comparable
	}
	return s
}

// ScoreEndpoints measures every exit and returns them best-first. Handy for the
// operator-facing "which exit should I pin?" view.
func ScoreEndpoints(addrs []string, samples int) []EndpointScore {
	out := make([]EndpointScore, len(addrs))
	for i, a := range addrs {
		out[i] = ScoreEndpoint(a, samples)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score < out[j].Score })
	return out
}

// FromSamples ranks authenticated round trips with the same weights as ICMP.
func FromSamples(addr string, samples []time.Duration, sent int) EndpointScore {
	s := EndpointScore{Addr: addr, LossPct: 100, Score: 1e9}
	if sent <= 0 || len(samples) == 0 {
		return s
	}
	s.Reachable = true
	for i, d := range samples {
		s.RTTms += float64(d) / float64(time.Millisecond)
		if i > 0 {
			s.JitterMs += math.Abs(float64(d-samples[i-1]) / float64(time.Millisecond))
		}
	}
	s.RTTms /= float64(len(samples))
	if len(samples) > 1 {
		s.JitterMs /= float64(len(samples) - 1)
	}
	s.LossPct = 100 * float64(sent-len(samples)) / float64(sent)
	s.Score = computeScore(s.RTTms, s.JitterMs, s.LossPct)
	return s
}
