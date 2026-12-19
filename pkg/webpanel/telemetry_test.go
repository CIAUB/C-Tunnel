package webpanel

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

func TestTelemetryRatesHistoryAndReset(t *testing.T) {
	s := &Server{telemetry: newTelemetryState()}
	view := func(rx, tx uint64) []tunnelView {
		return []tunnelView{{TunnelConfig: catalog.TunnelConfig{Name: "t1"}, Status: tunnel.Status{RxBytes: rx, TxBytes: tx}}}
	}
	start := time.Unix(1000, 0)
	first := s.observeTelemetry(view(0, 0), start)
	if len(first.Aggregate.RXHistory) != telemetrySamples || len(first.Tunnels["t1"].RXHistory) != telemetrySamples {
		t.Fatalf("history was not seeded: %+v", first)
	}
	if first.Aggregate.RateValid || first.Aggregate.SampleTimesMS[telemetrySamples-1] != 0 {
		t.Fatal("baseline counters must not create a measured sample")
	}
	secondTime := start.Add(2 * time.Second)
	second := s.observeTelemetry(view(2_000_000, 1_000_000), secondTime)
	if got := second.Aggregate.SampleTimesMS[telemetrySamples-1]; got != secondTime.UnixMilli() || !second.Aggregate.RateValid {
		t.Fatalf("timestamp = %d, valid = %t; want %d, true", got, second.Aggregate.RateValid, secondTime.UnixMilli())
	}
	t1 := second.Tunnels["t1"]
	if t1.RXMbps != 8 || t1.TXMbps != 4 {
		t.Fatalf("rates = %f/%f, want 8/4", t1.RXMbps, t1.TXMbps)
	}
	if t1.RXTotal != 2_000_000 || second.Aggregate.RXMbps != 8 {
		t.Fatalf("totals/aggregate wrong: %+v", second)
	}
	if t1.RXHistory[len(t1.RXHistory)-1] != 8 {
		t.Fatalf("latest history sample = %v", t1.RXHistory)
	}
	third := s.observeTelemetry(view(10, 20), start.Add(4*time.Second))
	if third.Tunnels["t1"].RXMbps != 0 || third.Tunnels["t1"].TXMbps != 0 {
		t.Fatalf("counter reset produced a rate: %+v", third.Tunnels["t1"])
	}
	if got := third.Aggregate.SampleTimesMS; got[telemetrySamples-1] != 0 || got[telemetrySamples-2] != secondTime.UnixMilli() {
		t.Fatal("counter reset must leave a gap and retain the prior measurement")
	}
	fourthTime := start.Add(6 * time.Second)
	fourth := s.observeTelemetry(view(10, 20), fourthTime)
	if !fourth.Aggregate.RateValid || fourth.Aggregate.RXMbps != 0 || fourth.Aggregate.SampleTimesMS[telemetrySamples-1] != fourthTime.UnixMilli() {
		t.Fatal("a measured zero must retain its timestamp")
	}
}

func TestVersionComparisonAndCache(t *testing.T) {
	for _, tc := range []struct {
		latest, current string
		want            bool
	}{
		{"v0.2.7", "0.2.6", true},
		{"v0.2.6", "0.2.6", false},
		{"v0.2.5", "0.2.6", false},
		{"v1.0.0", "0.99.9", true},
		{"bad", "0.2.6", false},
	} {
		if got := newerVersion(tc.latest, tc.current); got != tc.want {
			t.Errorf("newerVersion(%q,%q)=%v, want %v", tc.latest, tc.current, got, tc.want)
		}
	}
	original := fetchLatestRelease
	defer func() { fetchLatestRelease = original }()
	calls := 0
	fetchLatestRelease = func() (releaseResponse, error) {
		calls++
		return releaseResponse{TagName: "v9.9.9", HTMLURL: "https://github.com/CIAUB/C-Tunnel/releases/tag/v9.9.9"}, nil
	}
	s := &Server{}
	first := s.versionStatus()
	if !first.UpdateAvailable || first.Latest != "v9.9.9" || first.URL == "" {
		t.Fatalf("version status: %+v", first)
	}
	fetchLatestRelease = func() (releaseResponse, error) { calls++; return releaseResponse{}, nil }
	second := s.versionStatus()
	if calls != 1 || second.Latest != first.Latest {
		t.Fatalf("version cache miss: calls=%d status=%+v", calls, second)
	}
}

func TestOverviewReadsBackgroundHistoryWithoutSampling(t *testing.T) {
	s := &Server{telemetry: newTelemetryState()}
	views := []tunnelView{{TunnelConfig: catalog.TunnelConfig{Name: "ir-1"}, Status: tunnel.Status{RxBytes: 0}}}
	start := time.Now()
	s.observeTelemetry(views, start)
	views[0].Status.RxBytes = 1_000_000
	s.observeTelemetry(views, start.Add(time.Second))
	s.sampling.Store(true)
	for i := 0; i < 3; i++ { // page loads must not push the history along
		got := s.currentTelemetry(views, start.Add(time.Duration(2+i)*time.Second))
		if got.SampleSeconds != telemetryEvery.Seconds() || got.Aggregate.SampleTimesMS[telemetrySamples-1] != start.Add(time.Second).UnixMilli() {
			t.Fatal("reading history changed the latest timestamp or lost the sampling cadence")
		}
		if h := got.Tunnels["ir-1"].RXHistory; h[len(h)-1] != 8 {
			t.Fatalf("load %d: last sample %v, want 8 Mbps", i, h[len(h)-1])
		}
	}
}

func TestOverviewSharesPendingPeerCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache peerStatusCache
		configs := []catalog.TunnelConfig{{Name: "sample", Method: "xgre", Reverse: true}}
		local := func() []tunnel.Status { return []tunnel.Status{{Service: "active", LinkUp: true, Method: "xgre"}} }
		var calls atomic.Int32
		allow := make(chan struct{})
		check := func(_ []catalog.TunnelConfig, _ []tunnel.Status, record func(int, bool)) {
			calls.Add(1)
			<-allow
			record(0, true)
		}
		replies := make(chan bool, 10)
		for range cap(replies) {
			go func() {
				states := local()
				cache.apply(configs, states, check)
				replies <- states[0].Up()
			}()
		}
		synctest.Wait()
		if got := calls.Load(); got != 1 || len(replies) != 0 {
			t.Errorf("pending verification: %d probes and %d early responses", got, len(replies))
		}
		close(allow)
		for range cap(replies) {
			if !<-replies {
				t.Error("verified peer missing from first overview")
			}
		}
		states := local()
		cache.apply(configs, states, func(_ []catalog.TunnelConfig, _ []tunnel.Status, record func(int, bool)) { record(0, false) })
		if states[0].Up() {
			t.Fatal("overview reused an earlier positive after disconnect")
		}
	})
}

func BenchmarkOverviewPeerStatus(b *testing.B) {
	var cache peerStatusCache
	var configs []catalog.TunnelConfig
	var local []tunnel.Status
	for _, m := range catalog.Methods {
		configs = append(configs, catalog.TunnelConfig{Name: m.Name, Method: m.Name})
		local = append(local, tunnel.Status{Service: "active", LinkUp: true, Method: m.Name})
	}
	verify := func(tcs []catalog.TunnelConfig, _ []tunnel.Status, record func(int, bool)) {
		for i := range tcs {
			record(i, true)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		states := make([]tunnel.Status, len(local))
		for pb.Next() {
			copy(states, local)
			cache.apply(configs, states, verify)
			for i := range states {
				if !states[i].Up() {
					b.Errorf("lost verified state for %s", configs[i].Name)
					return
				}
			}
		}
	})
}

func TestTelemetryWrapAndSnapshotIsolation(t *testing.T) {
	var s Server
	views := []tunnelView{{TunnelConfig: catalog.TunnelConfig{Name: "t1"}}}
	start := time.Unix(1000, 0)
	var saved telemetryView
	for i := 0; i <= 3*telemetrySamples; i++ {
		views[0].Status.RxBytes += uint64(i) * 125000
		save := i == 2*telemetrySamples+7
		v := s.recordTelemetry(views, start.Add(time.Duration(i)*time.Second), save)
		if save {
			saved = v
		}
	}
	for i, rate := range saved.Tunnels["t1"].RXHistory {
		sample := telemetrySamples + 8 + i
		if rate != float64(sample) || saved.Aggregate.RXHistory[i] != rate || saved.Aggregate.SampleTimesMS[i] != start.Add(time.Duration(sample)*time.Second).UnixMilli() {
			t.Fatalf("misaligned history at %d: rate=%v want %d", i, rate, sample)
		}
	}
}
