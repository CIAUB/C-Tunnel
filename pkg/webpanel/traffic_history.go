package webpanel

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Each overview window contains at most 361 points, independent of tunnel
// count. The two shortest windows share the same four-second readings.
var trafficSteps = map[int]time.Duration{
	15: telemetryEvery, 360: time.Minute, 720: 2 * time.Minute,
	1440: 4 * time.Minute, 10080: 30 * time.Minute, 43200: 2 * time.Hour,
}

type trafficBucket struct {
	EndMS   int64
	Seconds float64
	RX, TX  float64
	Gap     bool `json:",omitempty"`
}

type trafficHistory map[int][]trafficBucket

func (h trafficHistory) record(now time.Time, seconds, rx, tx float64) {
	// A late reading averages across an outage, not a measured live interval.
	if seconds <= 0 || seconds > telemetryEvery.Seconds()*1.5 {
		return
	}
	end := now.UnixMilli()
	for minutes, step := range trafficSteps {
		rows := h[minutes]
		start := end - int64(minutes)*60000
		drop := 0
		for drop < len(rows) && rows[drop].EndMS < start {
			drop++
		}
		if drop > 0 {
			n := copy(rows, rows[drop:])
			clear(rows[n:])
			rows = rows[:n]
		}
		var last int64
		if len(rows) > 0 {
			last = rows[len(rows)-1].EndMS
			if end <= last {
				continue
			}
		}
		if last == 0 || last/step.Milliseconds() != end/step.Milliseconds() {
			rows = append(rows, trafficBucket{})
		}
		b := &rows[len(rows)-1]
		b.EndMS = end
		b.Gap = b.Gap || last != 0 && end-last > telemetryEvery.Milliseconds()*3/2
		// Weight by measured time so polling jitter doesn't bias the mean.
		b.Seconds += seconds
		b.RX += (rx - b.RX) * seconds / b.Seconds
		b.TX += (tx - b.TX) * seconds / b.Seconds
		h[minutes] = rows
	}
}

// Only replace the overview curves. Live rates, cumulative counters and the
// individual tunnel sparklines continue to use the original sampler.
func (s *Server) trafficWindow(view *telemetryView, minutes int, now time.Time) {
	// Slice the existing full-resolution series, including pre-upgrade snapshots.
	series := minutes
	if minutes == 5 {
		series = 15
	} else if _, ok := trafficSteps[minutes]; !ok {
		minutes, series = 15, 15
	}
	step := trafficSteps[series]
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	if s.telemetry == nil {
		return
	}
	rows := s.telemetry.history[series]
	view.BucketSeconds = step.Seconds()
	a := &view.Aggregate
	a.SampleTimesMS = make([]int64, 0, len(rows))
	a.RXHistory = make([]float64, 0, len(rows))
	a.TXHistory = make([]float64, 0, len(rows))
	start := now.Add(-time.Duration(minutes) * time.Minute).UnixMilli()
	for _, b := range rows {
		if b.EndMS < start {
			continue
		}
		if b.Gap && len(a.SampleTimesMS) > 0 {
			// The existing chart treats zero timestamps as breaks.
			a.SampleTimesMS = append(a.SampleTimesMS, 0)
			a.RXHistory = append(a.RXHistory, 0)
			a.TXHistory = append(a.TXHistory, 0)
		}
		a.SampleTimesMS = append(a.SampleTimesMS, b.EndMS)
		a.RXHistory = append(a.RXHistory, b.RX)
		a.TXHistory = append(a.TXHistory, b.TX)
	}
}

const historyFile = "panel-traffic.json"

func loadTrafficHistory(dir string, now time.Time) (trafficHistory, error) {
	f, err := os.Open(filepath.Join(dir, historyFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var saved trafficHistory
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&saved); err != nil {
		return nil, err
	}
	h := make(trafficHistory)
	for minutes, step := range trafficSteps {
		start := now.Add(-time.Duration(minutes) * time.Minute).UnixMilli()
		var prev int64
		for _, b := range saved[minutes] {
			if b.EndMS < start || b.EndMS > now.UnixMilli() || b.Seconds <= 0 || b.RX < 0 || b.TX < 0 ||
				b.EndMS/step.Milliseconds() <= prev/step.Milliseconds() {
				continue
			}
			h[minutes] = append(h[minutes], b)
			prev = b.EndMS
		}
	}
	return h, nil
}

func (s *Server) restoreTrafficHistory() {
	h, err := loadTrafficHistory(s.storeDir, time.Now())
	if err == nil {
		s.telemetry.history = h
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Printf("load panel traffic history: %v", err)
	}
}

func (s *Server) saveTrafficHistory() {
	s.telemetryMu.Lock()
	h := make(trafficHistory)
	for minutes, rows := range s.telemetry.history {
		h[minutes] = append([]trafficBucket(nil), rows...)
	}
	s.telemetryMu.Unlock()
	if len(h) > 0 {
		if err := atomicJSON(filepath.Join(s.storeDir, historyFile), h); err != nil {
			log.Printf("save panel traffic history: %v", err)
		}
	}
}
