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
	BucketSeconds float64                    `json:"bucket_seconds,omitempty"`
	SampleSeconds float64                    `json:"sample_seconds"`
	Aggregate     telemetrySeries            `json:"aggregate"`
	Tunnels       map[string]telemetrySeries `json:"tunnels"`
}

type telemetryState struct {
	generation uint64
	history    trafficHistory
	last       time.Time
	aggregate  telemetrySeries
	tunnels    map[string]*telemetryTunnel
	pings      map[string]tunnel.PingResult
}

type telemetryTunnel struct {
	generation uint64
	rx         uint64
	tx         uint64
	series     telemetrySeries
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
		history:   make(trafficHistory),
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

func (s *Server) observeTelemetry(views []tunnelView, now time.Time) telemetryView {
	return s.recordTelemetry(views, now, true)
}

// Background sampling mutates the owned series under the lock. Only callers
// sending a response need a detached copy of the complete history.
func (s *Server) recordTelemetry(views []tunnelView, now time.Time, snapshot bool) telemetryView {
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

	st.generation++
	// The next write replaces the oldest sample in every fixed-size series.
	slot := int((st.generation - 1) % telemetrySamples)
	aggregateValid := dt > 0
	var aggRX, aggTX float64
	var totalRX, totalTX uint64
	for i := range views {
		view := &views[i]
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
		t.series.RXHistory[slot] = rx
		t.series.TXHistory[slot] = tx
		if pr, ok := st.pings[view.Name]; ok && view.Status.Service == "active" {
			t.series.PingOK = pr.OK
			t.series.RTTMs = pr.RTTMs
			t.series.JitterMs = pr.JitterMs
			t.series.LossPct = pr.LossPct
			t.series.PingProbe = pr.Probe
			t.series.RTTHistory[slot] = pr.RTTMs
		} else {
			t.series.PingOK = false
			t.series.RTTMs = 0
			t.series.JitterMs = 0
			t.series.LossPct = 0
			t.series.RTTHistory[slot] = 0
		}
		aggRX += rx
		aggTX += tx
		totalRX += view.Status.RxBytes
		totalTX += view.Status.TxBytes
		t.generation = st.generation
		if !existing {
			st.tunnels[view.Name] = t
		}
	}
	for name, t := range st.tunnels {
		if t.generation != st.generation {
			delete(st.tunnels, name)
		}
	}
	for name := range st.pings {
		if _, active := st.tunnels[name]; !active {
			delete(st.pings, name)
		}
	}

	// Zero timestamps mark slots without a measured aggregate rate. They
	// preserve history alignment without drawing the initialized or reset counters.
	var sampleTime int64
	if aggregateValid {
		sampleTime = now.UnixMilli()
		st.history.record(now, dt, aggRX, aggTX)
	}
	st.aggregate.RateValid = aggregateValid
	st.aggregate.SampleTimesMS[slot] = sampleTime
	st.aggregate.RXMbps, st.aggregate.TXMbps = aggRX, aggTX
	st.aggregate.RXTotal, st.aggregate.TXTotal = totalRX, totalTX
	st.aggregate.RXHistory[slot] = aggRX
	st.aggregate.TXHistory[slot] = aggTX

	if !snapshot {
		return telemetryView{}
	}
	out := telemetryView{
		SampleSeconds: dt,
		Aggregate:     copyTelemetrySeries(st.aggregate, st.generation),
		Tunnels:       make(map[string]telemetrySeries, len(st.tunnels)),
	}
	for name, t := range st.tunnels {
		out.Tunnels[name] = copyTelemetrySeries(t.series, st.generation)
	}
	return out
}

// Copy both halves in chronological order only when a consumer needs them.
func chronological[T float64 | int64](history []T, next int) []T {
	if len(history) == 0 {
		return nil
	}
	out := make([]T, len(history))
	n := copy(out, history[next:])
	copy(out[n:], history[:next])
	return out
}

func copyTelemetrySeries(s telemetrySeries, generation uint64) telemetrySeries {
	next := int(generation % telemetrySamples)
	s.SampleTimesMS = chronological(s.SampleTimesMS, next)
	s.RXHistory = chronological(s.RXHistory, next)
	s.TXHistory = chronological(s.TXHistory, next)
	s.RTTHistory = chronological(s.RTTHistory, next)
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
	out.Aggregate = copyTelemetrySeries(st.aggregate, st.generation)
	for i := range views {
		v := &views[i]
		if t := st.tunnels[v.Name]; t != nil {
			out.Tunnels[v.Name] = copyTelemetrySeries(t.series, st.generation)
		}
	}
	return out
}

// Concurrent overview requests share in-flight checks. Each response waits
// for evidence about its own configuration and never publishes an old result.
type peerStatusCache struct {
	mu   sync.Mutex
	rows map[string]*peerSample
}

type peerSample struct {
	config   catalog.TunnelConfig
	method   string
	done     chan struct{}
	verified bool
}

func (p *peerStatusCache) apply(configs []catalog.TunnelConfig, states []tunnel.Status, verify func([]catalog.TunnelConfig, []tunnel.Status, func(int, bool))) {
	p.mu.Lock()
	if p.rows == nil {
		p.rows = make(map[string]*peerSample)
	}
	var pending []catalog.TunnelConfig
	var local []tunnel.Status
	var owned []*peerSample
	samples := make([]*peerSample, len(configs))
	for i, tc := range configs {
		if !states[i].Up() {
			continue
		}
		sample := p.rows[tc.Name]
		if sample == nil || sample.method != states[i].Method || !reflect.DeepEqual(tc, sample.config) {
			if pending == nil {
				n := len(configs) - i
				pending = make([]catalog.TunnelConfig, 0, n)
				local = make([]tunnel.Status, 0, n)
				owned = make([]*peerSample, 0, n)
			}
			sample = &peerSample{config: tc, method: states[i].Method, done: make(chan struct{})}
			p.rows[tc.Name] = sample
			pending = append(pending, tc)
			local = append(local, states[i])
			owned = append(owned, sample)
		}
		samples[i] = sample
	}
	p.mu.Unlock()
	if len(pending) > 0 {
		verify(pending, local, func(i int, verified bool) {
			sample := owned[i]
			p.mu.Lock()
			if p.rows[sample.config.Name] == sample {
				delete(p.rows, sample.config.Name)
			}
			sample.verified = verified
			close(sample.done)
			p.mu.Unlock()
		})
	}
	for i, sample := range samples {
		if sample != nil {
			<-sample.done
			states[i].LinkUp = sample.verified
		}
	}
}
