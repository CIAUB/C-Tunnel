package dpi

import (
	"bytes"
	"fmt"
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func TestAdaptiveFECLossTrackerReordering(t *testing.T) {
	var tracker AdaptiveFECLossTracker
	for group := uint32(1); group < 72; group++ {
		for _, shard := range []byte{ShardData1, ShardData0} {
			if group == 3 && shard == ShardData0 {
				continue
			}
			if group == 64 && shard == ShardData1 {
				continue
			}
			if report, ok := tracker.Observe(group, shard); ok {
				t.Fatalf("early report: %+v", report)
			}
			tracker.Observe(group, shard)
		}
	}
	tracker.Observe(64, ShardData1)
	tracker.Observe(3, ShardParity)
	report, ok := tracker.Observe(72, ShardData1)
	want := AdaptiveFECReport{ThroughGroup: 64, Expected: 128, Lost: 1}
	if !ok || report != want {
		t.Fatalf("report = %+v, %t, want %+v", report, ok, want)
	}
	if _, ok := tracker.Observe(72, ShardData0); ok {
		t.Fatal("second shard repeated the report")
	}

	wire := report.AppendTo([]byte{0x12})
	parsed, ok := ParseAdaptiveFECReport(wire[1:])
	if !ok || parsed != report || len(wire) != 1+AdaptiveFECReportSize || wire[0] != 0x12 {
		t.Fatalf("round trip = %+v, %t, %x", parsed, ok, wire)
	}
	for _, bad := range [][]byte{
		wire[:len(wire)-2], wire,
		(AdaptiveFECReport{ThroughGroup: 0, Expected: 128}).AppendTo(nil),
		(AdaptiveFECReport{ThroughGroup: 64, Expected: 127}).AppendTo(nil),
		(AdaptiveFECReport{ThroughGroup: 64, Expected: 128, Lost: 129}).AppendTo(nil),
	} {
		if _, ok := ParseAdaptiveFECReport(bad); ok {
			t.Fatalf("accepted invalid report %x", bad)
		}
	}
}

func TestAdaptiveFECEncoderPolicy(t *testing.T) {
	var encoder AdaptiveFECEncoder
	now := time.Unix(1, 0)
	parityDst := make([]byte, fecMaxParitySize)
	sendPairs := func(n int) int {
		t.Helper()
		protected := 0
		for range n {
			for want := byte(ShardData0); want <= ShardData1; want++ {
				group, shard := encoder.Next(now)
				if group == 0 || shard != want {
					t.Fatalf("group, shard = %d, %d, want nonzero, %d", group, shard, want)
				}
				parity, parityGroup := encoder.Commit([]byte{shard}, parityDst)
				if parity == nil {
					continue
				}
				if shard != ShardData1 || parityGroup != group || !bytes.Equal(parity, []byte{0, 1, 0, 1, 1}) {
					t.Fatalf("unexpected parity %x for group %d shard %d, want group %d", parity, parityGroup, shard, group)
				}
				protected++
			}
		}
		return protected
	}
	if got := sendPairs(64); got != 0 {
		t.Fatalf("with no feedback protected %d pairs", got)
	}
	for _, tt := range []struct {
		lost uint16
		want int
	}{{1, 0}, {2, 1}, {4, 2}, {9, 4}, {0, 0}, {9, 4}} {
		report := AdaptiveFECReport{ThroughGroup: encoder.lastComplete, Expected: 128, Lost: tt.lost}
		if !encoder.ApplyReport(report, now) {
			t.Fatalf("rejected valid report %+v", report)
		}
		if encoder.ApplyReport(report, now.Add(time.Second)) {
			t.Fatalf("accepted duplicate report %+v", report)
		}
		if got := sendPairs(4); got != tt.want {
			t.Fatalf("lost %d, protected %d pairs, want %d", tt.lost, got, tt.want)
		}
	}
	for _, bad := range []AdaptiveFECReport{
		{ThroughGroup: encoder.lastComplete + 1, Expected: 128, Lost: 12},
		{ThroughGroup: encoder.lastComplete - 8, Expected: 128, Lost: 12},
		{ThroughGroup: encoder.lastComplete, Expected: 128, Lost: 129},
		{ThroughGroup: encoder.lastComplete, Expected: 1, Lost: 1},
	} {
		if encoder.ApplyReport(bad, now) {
			t.Fatalf("accepted invalid report %+v", bad)
		}
	}
	now = now.Add(6 * time.Second)
	if got := sendPairs(4); got != 0 {
		t.Fatalf("with expired feedback protected %d pairs", got)
	}
}

func TestAdaptiveFECGroupWrap(t *testing.T) {
	now := time.Unix(1, 0)
	const first = math.MaxUint32 - 67
	encoder := AdaptiveFECEncoder{
		group:        first,
		lastComplete: first - 1,
		lastReport:   first - 1,
	}
	var tracker AdaptiveFECLossTracker
	parityDst := make([]byte, fecMaxParitySize)
	sawWrappedReport := false
	for offset := range 115 {
		expectedGroup := uint32(uint64(first) + uint64(offset))
		if offset >= 68 {
			expectedGroup++
		}
		for want := byte(ShardData0); want <= ShardData1; want++ {
			group, shard := encoder.Next(now)
			if group != expectedGroup || shard != want {
				t.Fatalf("group, shard = %d, %d, want %d, %d", group, shard, expectedGroup, want)
			}
			encoder.Commit([]byte{shard}, parityDst)
			if report, ok := tracker.Observe(group, shard); ok {
				if !encoder.ApplyReport(report, now) {
					t.Fatalf("sender rejected valid report %+v", report)
				}
				if report.ThroughGroup < first {
					sawWrappedReport = true
					if report.Lost != 0 {
						t.Fatalf("loss after group wrap = %d", report.Lost)
					}
				}
			}
		}
	}
	if !sawWrappedReport {
		t.Fatal("receiver produced no report across the wrap")
	}
}

func TestAdaptiveFECLossSimulation(t *testing.T) {
	for _, lossPercent := range []int{0, 2, 5, 10} {
		t.Run(fmt.Sprintf("loss=%d%%", lossPercent), func(t *testing.T) {
			const originals = 100000
			now := time.Unix(1, 0)
			originalRNG := rand.New(rand.NewPCG(1, 2))
			parityRNG := rand.New(rand.NewPCG(3, 4))
			var encoder AdaptiveFECEncoder
			var decoder FECDecoder
			var tracker AdaptiveFECLossTracker
			var originalLost, parityPackets, recovered uint64
			var firstLost bool
			parityDst := make([]byte, fecMaxParitySize)
			for i := range originals {
				payload := []byte{byte(i), byte(i >> 8), byte(i >> 16)}
				group, shard := encoder.Next(now)
				parity, parityGroup := encoder.Commit(payload, parityDst)
				lost := originalRNG.IntN(100) < lossPercent
				if shard == ShardData0 {
					firstLost = lost
				}
				if !lost {
					if report, ok := tracker.Observe(group, shard); ok && !encoder.ApplyReport(report, now) {
						t.Fatalf("sender rejected report %+v", report)
					}
					if decoder.OnData(group, shard, payload) != nil {
						t.Fatal("original arrived after its parity")
					}
				} else {
					originalLost++
				}
				if parity != nil {
					parityPackets++
					if parityRNG.IntN(100) >= lossPercent {
						if got := decoder.OnParity(parityGroup, parity); got != nil {
							if firstLost == lost {
								t.Fatalf("unexpected recovery for group %d with firstLost=%t and secondLost=%t", group, firstLost, lost)
							}
							want := i
							if firstLost {
								want--
							}
							expected := []byte{byte(want), byte(want >> 8), byte(want >> 16)}
							if !bytes.Equal(got, expected) {
								t.Fatalf("group %d recovered %x, want %x", group, got, expected)
							}
							recovered++
						}
					}
				}
				now = now.Add(time.Millisecond)
			}

			t.Logf("originals=%d lost=%d parity=%d (%.2f%% of originals) recovered=%d (%.2f%% of losses) residual=%d",
				originals, originalLost, parityPackets, 100*float64(parityPackets)/originals,
				recovered, 100*float64(recovered)/max(1, float64(originalLost)), originalLost-recovered)
			if lossPercent == 0 {
				if originalLost != 0 || parityPackets != 0 || recovered != 0 {
					t.Fatal("clean link used parity or lost data")
				}
				return
			}
			if recovered == 0 || recovered >= originalLost || parityPackets > originals/2 {
				t.Fatalf("loss simulation produced invalid parity or recovery figures")
			}
			minParity := map[int]uint64{2: 7000, 5: 20000, 10: 40000}[lossPercent]
			if parityPackets < minParity {
				t.Fatalf("sent %d parity packets, want at least %d", parityPackets, minParity)
			}
		})
	}
}
