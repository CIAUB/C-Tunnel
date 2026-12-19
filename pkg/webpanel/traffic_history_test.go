package webpanel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestTrafficHistoryWindows(t *testing.T) {
	c, store, _ := setup(t)
	c.login(store.PanelCode)
	c.server.sampling.Store(true)
	now := time.Now().Truncate(time.Minute)
	h := make(trafficHistory)
	// One point beyond retention, plus one within each requested window.
	for _, minutes := range []int{44000, 42000, 9600, 1300, 700, 320, 10} {
		h.record(now.Add(-time.Duration(minutes)*time.Minute), 4, 8, 2)
	}
	c.server.telemetry.history = h
	for i, minutes := range []int{15, 360, 720, 1440, 10080, 43200} {
		res, data := c.do("GET", "/api/overview?traffic="+strconv.Itoa(minutes), nil)
		if res.StatusCode != 200 {
			t.Fatalf("overview %d: %v", minutes, data)
		}
		view := data["telemetry"].(map[string]any)
		a := view["aggregate"].(map[string]any)
		times := a["sample_times_ms"].([]any)
		if len(times) != 2*i+1 || len(a["rx_history"].([]any)) != len(times) || len(a["tx_history"].([]any)) != len(times) || view["bucket_seconds"] != trafficSteps[minutes].Seconds() {
			t.Fatalf("%d minutes: unexpected rows or missing gaps: %v", minutes, view)
		}
		for j := 1; j < len(times); j += 2 {
			if times[j] != float64(0) {
				t.Fatalf("missing gap before sample %d", j+1)
			}
		}
	}
	// Add a fresh point after checking the larger, coarser windows.
	h.record(now.Add(-2*time.Minute), 4, 11, 3)
	res, data := c.do("GET", "/api/overview?traffic=5", nil)
	if res.StatusCode != 200 {
		t.Fatalf("5m: %v", data)
	}
	view := data["telemetry"].(map[string]any)
	a := view["aggregate"].(map[string]any)
	if view["bucket_seconds"] != float64(4) || !slices.Equal(a["rx_history"].([]any), []any{float64(11)}) {
		t.Fatalf("5m did not isolate the latest full-resolution reading: %v", a["rx_history"])
	}
}

func TestTrafficHistoryRestart(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(dir, "127.0.0.1:0")
	start := time.Now().Truncate(time.Minute).Add(-time.Minute)
	s.observeTelemetry(nil, start)
	s.observeTelemetry(nil, start.Add(4*time.Second))
	s.telemetry.history.record(start.Add(6*time.Second), 2, 12, 6)
	// A normal service restart must flush data before the periodic snapshot.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Serve(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, historyFile))
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("expected private snapshot: %v %v", info, err)
	}
	fresh := NewServer(dir, "")
	var view telemetryView
	fresh.trafficWindow(&view, 360, time.Now())
	if !slices.Equal(view.Aggregate.RXHistory, []float64{4}) || !slices.Equal(view.Aggregate.TXHistory, []float64{2}) {
		t.Fatalf("lost time-weighted mean: %v", view.Aggregate)
	}
	fresh.observeTelemetry(nil, start.Add(20*time.Second))
	fresh.observeTelemetry(nil, start.Add(24*time.Second))
	fresh.trafficWindow(&view, 15, time.Now())
	if !slices.Equal(view.Aggregate.SampleTimesMS, []int64{start.UnixMilli() + 6000, 0, start.UnixMilli() + 24000}) {
		t.Fatalf("restart gap: %v", view.Aggregate.SampleTimesMS)
	}
	fresh.trafficWindow(&view, 15, start.Add(16*time.Minute))
	if len(view.Aggregate.SampleTimesMS) != 0 {
		t.Fatal("expired data survived")
	}
}

func TestTrafficHistoryBounded(t *testing.T) {
	h := make(trafficHistory)
	start := time.Unix(1800000000, 0)
	for i := 0; i < 650000; i++ {
		h.record(start.Add(time.Duration(i)*telemetryEvery), 4, 10, 0)
	}
	for minutes, step := range trafficSteps {
		n := int(time.Duration(minutes) * time.Minute / step)
		if got := len(h[minutes]); got < n || got > n+1 {
			t.Fatalf("%d minutes: %d buckets, want %d or %d", minutes, got, n, n+1)
		}
	}
}

func TestFiveMinuteTrafficUsesPersistedRawSamples(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(dir, "")
	now := time.Now().Truncate(telemetryEvery)
	for i := 0; i <= 225; i++ {
		s.telemetry.history.record(now.Add(time.Duration(i-225)*telemetryEvery), 4, float64(i), float64(225-i))
	}
	s.saveTrafficHistory()
	// Read the snapshot at the same instant so the exact 15m boundary is deterministic.
	saved, err := loadTrafficHistory(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	fresh := &Server{telemetry: newTelemetryState()}
	fresh.telemetry.history = saved
	var view telemetryView
	for _, minutes := range []int{5, 15, 5, 0} {
		fresh.trafficWindow(&view, minutes, now)
		count := 226
		if minutes == 5 {
			count = 76
		}
		a := view.Aggregate
		if view.BucketSeconds != 4 || len(a.SampleTimesMS) != count || len(a.RXHistory) != count || len(a.TXHistory) != count {
			t.Fatalf("%dm: got %d samples at %gs", minutes, len(a.SampleTimesMS), view.BucketSeconds)
		}
		for i, ms := range a.SampleTimesMS {
			age := count - 1 - i
			if ms != now.Add(-time.Duration(age)*telemetryEvery).UnixMilli() || a.RXHistory[i] != float64(225-age) || a.TXHistory[i] != float64(age) {
				t.Fatalf("%dm: changed reading at %d", minutes, i)
			}
		}
	}
}
