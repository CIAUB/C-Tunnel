package webpanel

import (
	"reflect"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

const telemetrySamples = 60

type telemetrySeries struct {
	RateValid     bool      `json:"rate_valid"`
	SampleTimesMS []int64   `json:"sample_times_ms,omitempty"`
	RXMbps        float64   `json:"rx_mbps"`
	TXMbps        float64   `json:"tx_mbps"`
	RXTotal       uint64    `json:"rx_total"`
	TXTotal       uint64    `json:"tx_total"`
	RXHistory     []float64 `json:"rx_history"`
	TXHistory     []float64 `json:"tx_history"`
	RTTMs         float64   `json:"rtt_ms"`
	JitterMs      float64   `json:"jitter_ms"`
	LossPct       float64   `json:"loss_pct"`
	PingOK        bool      `json:"ping_ok"`
	PingProbe     string    `json:"ping_probe,omitempty"`
	RTTHistory    []float64 `json:"rtt_history"`
}

type telemetryView struct {
	SampleSeconds float64                    `json:"sample_seconds"`
	Aggregate     telemetrySeries            `json:"aggregate"`
	Tunnels       map[string]telemetrySeries `json:"tunnels"`
}

type telemetryState struct {
	last      time.Time
	aggregate telemetrySeries
	tunnels   map[string]*telemetryTunnel
	pings     map[string]tunnel.PingResult
}

type telemetryTunnel struct {
	rx     uint64
	tx     uint64
	series telemetrySeries
}

func newSeries() telemetrySeries {
	return telemetrySeries{
		RXHistory:  make([]float64, telemetrySamples),
		TXHistory:  make([]float64, telemetrySamples),
		RTTHistory: make([]float64, telemetrySamples),
	}
}

func newTelemetryState() *telemetryState {
	aggregate := newSeries()
	aggregate.SampleTimesMS = make([]int64, telemetrySamples)
	return &telemetryState{
		aggregate: aggregate,
		tunnels:   map[string]*telemetryTunnel{},
		pings:     map[string]tunnel.PingResult{},
	}
}

func (s *Server) setPingResult(name string, pr tunnel.PingResult) {
	s.telemetryMu.Lock()
	if s.telemetry == nil {
		s.telemetry = newTelemetryState()
	}
	if s.telemetry.pings == nil {
		s.telemetry.pings = map[string]tunnel.PingResult{}
	}
	s.telemetry.pings[name] = pr
	s.telemetryMu.Unlock()
}

func appendSample[T float64 | int64](history []T, value T) []T {
	if len(history) >= telemetrySamples {
		copy(history, history[len(history)-telemetrySamples+1:])
		history[telemetrySamples-1] = value
		return history
	}
	return append(history, value)
}

func (s *Server) observeTelemetry(views []tunnelView, now time.Time) telemetryView {
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	st := s.telemetry
	if st == nil {
		st = newTelemetryState()
		s.telemetry = st
	}
	dt := 0.0
	if !st.last.IsZero() {
		dt = now.Sub(st.last).Seconds()
		if dt < 0 {
			dt = 0
		}
	}
	st.last = now

	seen := make(map[string]bool, len(views))
	next := make(map[string]*telemetryTunnel, len(views))
	aggregateValid := dt > 0
	var aggRX, aggTX float64
	var totalRX, totalTX uint64
	for _, view := range views {
		seen[view.Name] = true
		t := st.tunnels[view.Name]
		existing := t != nil
		if !existing {
			t = &telemetryTunnel{rx: view.Status.RxBytes, tx: view.Status.TxBytes, series: newSeries()}
		}
		rx, tx := 0.0, 0.0
		t.series.RateValid = dt > 0 && existing && view.Status.RxBytes >= t.rx && view.Status.TxBytes >= t.tx
		aggregateValid = aggregateValid && t.series.RateValid
		if t.series.RateValid {
			rx = float64(view.Status.RxBytes-t.rx) * 8 / dt / 1e6
			tx = float64(view.Status.TxBytes-t.tx) * 8 / dt / 1e6
		}
		t.rx, t.tx = view.Status.RxBytes, view.Status.TxBytes
		t.series.RXMbps, t.series.TXMbps = rx, tx
		t.series.RXTotal, t.series.TXTotal = view.Status.RxBytes, view.Status.TxBytes
		t.series.RXHistory = appendSample(t.series.RXHistory, rx)
		t.series.TXHistory = appendSample(t.series.TXHistory, tx)
		if pr, ok := st.pings[view.Name]; ok && view.Status.Service == "active" {
			t.series.PingOK = pr.OK
			t.series.RTTMs = pr.RTTMs
			t.series.JitterMs = pr.JitterMs
			t.series.LossPct = pr.LossPct
			t.series.PingProbe = pr.Probe
			t.series.RTTHistory = appendSample(t.series.RTTHistory, pr.RTTMs)
		} else {
			t.series.PingOK = false
			t.series.RTTMs = 0
			t.series.JitterMs = 0
			t.series.LossPct = 0
			t.series.RTTHistory = appendSample(t.series.RTTHistory, 0)
		}
		aggRX += rx
		aggTX += tx
		totalRX += view.Status.RxBytes
		totalTX += view.Status.TxBytes
		next[view.Name] = t
	}
	for name := range st.tunnels {
		if !seen[name] {
			delete(st.tunnels, name)
			delete(st.pings, name)
		}
	}
	for name, t := range next {
		st.tunnels[name] = t
	}
	// Zero timestamps mark slots without a measured aggregate rate. They
	// preserve history alignment without drawing the initialized or reset counters.
	var sampleTime int64
	if aggregateValid {
		sampleTime = now.UnixMilli()
	}
	st.aggregate.RateValid = aggregateValid
	st.aggregate.SampleTimesMS = appendSample(st.aggregate.SampleTimesMS, sampleTime)
	st.aggregate.RXMbps, st.aggregate.TXMbps = aggRX, aggTX
	st.aggregate.RXTotal, st.aggregate.TXTotal = totalRX, totalTX
	st.aggregate.RXHistory = appendSample(st.aggregate.RXHistory, aggRX)
	st.aggregate.TXHistory = appendSample(st.aggregate.TXHistory, aggTX)

	out := telemetryView{
		SampleSeconds: dt,
		Aggregate:     copyTelemetrySeries(st.aggregate),
		Tunnels:       make(map[string]telemetrySeries, len(next)),
	}
	for name, t := range next {
		out.Tunnels[name] = copyTelemetrySeries(t.series)
	}
	return out
}

func copyTelemetrySeries(s telemetrySeries) telemetrySeries {
	s.SampleTimesMS = append([]int64(nil), s.SampleTimesMS...)
	s.RXHistory = append([]float64(nil), s.RXHistory...)
	s.TXHistory = append([]float64(nil), s.TXHistory...)
	s.RTTHistory = append([]float64(nil), s.RTTHistory...)
	return s
}

// currentTelemetry returns the chart data for the overview. While the panel
// service samples in the background a page load only reads the history; a
// server without the sampler (tests, embedded use) samples on each request.
func (s *Server) currentTelemetry(views []tunnelView, now time.Time) telemetryView {
	if !s.sampling.Load() {
		return s.observeTelemetry(views, now)
	}
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	out := telemetryView{SampleSeconds: telemetryEvery.Seconds(), Tunnels: make(map[string]telemetrySeries, len(views))}
	st := s.telemetry
	if st == nil {
		return out
	}
	out.Aggregate = copyTelemetrySeries(st.aggregate)
	for _, v := range views {
		if t := st.tunnels[v.Name]; t != nil {
			out.Tunnels[v.Name] = copyTelemetrySeries(t.series)
		}
	}
	return out
}

// Overview refreshes every four seconds, often from several browsers at once.
// Keep one bounded batch of probes in flight. GETs only read its recent results.
type peerStatusCache struct {
	mu      sync.Mutex
	rows    map[string]*peerSample
	running bool
}

type peerSample struct {
	config   catalog.TunnelConfig
	method   string
	verified bool
	at       time.Time
}

func (p *peerStatusCache) apply(configs []catalog.TunnelConfig, states []tunnel.Status, verify func([]catalog.TunnelConfig, []tunnel.Status, func(int, bool))) {
	p.mu.Lock()
	defer p.mu.Unlock()
	current := make(map[string]*peerSample, len(configs))
	var pending []catalog.TunnelConfig
	var local []tunnel.Status
	var samples []*peerSample
	for i, tc := range configs {
		state := states[i]
		if !state.Up() {
			continue
		}
		sample := p.rows[tc.Name]
		if sample == nil || sample.method != state.Method || !reflect.DeepEqual(tc, sample.config) {
			sample = &peerSample{config: tc, method: state.Method}
		}
		current[tc.Name] = sample
		age := time.Since(sample.at)
		states[i].LinkUp = sample.verified && age < 12*time.Second
		if !p.running && age >= 4*time.Second {
			pending = append(pending, tc)
			local = append(local, state)
			samples = append(samples, sample)
		}
	}
	p.rows = current
	if len(pending) == 0 {
		return
	}
	p.running = true
	go func() {
		verify(pending, local, func(i int, ok bool) {
			p.mu.Lock()
			samples[i].verified, samples[i].at = ok, time.Now()
			p.mu.Unlock()
		})
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
	}()
}
