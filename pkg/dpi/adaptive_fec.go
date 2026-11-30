package dpi

import (
	"encoding/binary"
	"math"
	"math/bits"
	"time"
)

const (
	AdaptiveFECReportSize = 8

	adaptiveFECSampleGroups    = 64
	adaptiveFECSampleOriginals = 2 * adaptiveFECSampleGroups
	adaptiveFECReorderGroups   = 8
	adaptiveFECReportInterval  = 32
	adaptiveFECFeedbackTimeout = 5 * time.Second
)

// AdaptiveFECReport describes direct original delivery over the last 64 settled
// pairs, through the given group inclusive. The transport must authenticate it.
type AdaptiveFECReport struct {
	ThroughGroup uint32
	Expected     uint16
	Lost         uint16
}

func (r AdaptiveFECReport) AppendTo(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, r.ThroughGroup)
	dst = binary.BigEndian.AppendUint16(dst, r.Expected)
	return binary.BigEndian.AppendUint16(dst, r.Lost)
}

func ParseAdaptiveFECReport(payload []byte) (AdaptiveFECReport, bool) {
	if len(payload) != AdaptiveFECReportSize {
		return AdaptiveFECReport{}, false
	}
	report := AdaptiveFECReport{
		ThroughGroup: binary.BigEndian.Uint32(payload[:4]),
		Expected:     binary.BigEndian.Uint16(payload[4:6]),
		Lost:         binary.BigEndian.Uint16(payload[6:]),
	}
	return report, report.valid()
}

func (r AdaptiveFECReport) valid() bool {
	return r.ThroughGroup != 0 && r.Expected == adaptiveFECSampleOriginals && r.Lost <= r.Expected
}

// AdaptiveFECEncoder assigns originals to XOR pairs even when parity is off,
// so a peer can measure raw packet loss. Calls must be serialized per direction.
type AdaptiveFECEncoder struct {
	group        uint32
	shard        byte
	lastComplete uint32
	wrapped      bool
	lastReport   uint32
	lastFeedback time.Time
	spacing      uint32
	protect      bool
	first        [fecMaxSize]byte
	firstLen     int
}

// Next gives the header fields for an original. Commit follows a successful send.
func (e *AdaptiveFECEncoder) Next(now time.Time) (group uint32, shard byte) {
	if e.group == 0 {
		e.group = 1
	}
	if e.shard == ShardData0 {
		e.protect = e.spacing != 0 &&
			now.Sub(e.lastFeedback) < adaptiveFECFeedbackTimeout &&
			e.group%e.spacing == 0
	}
	return e.group, e.shard
}

// Commit returns parity only after the second original of a selected pair.
// A pair too large for dst continues on the same original sequence without parity.
func (e *AdaptiveFECEncoder) Commit(data, dst []byte) (parity []byte, group uint32) {
	if e.shard == ShardData0 {
		e.shard = ShardData1
		e.protect = e.protect && len(data) <= fecMaxSize
		if e.protect {
			e.firstLen = copy(e.first[:], data)
		}
		return nil, 0
	}
	group = e.group
	e.lastComplete = group
	e.group++
	if e.group == 0 {
		e.group = 1
		e.wrapped = true
	}
	e.shard = ShardData0
	if !e.protect || len(data) > fecMaxSize || cap(dst) < 4+max(e.firstLen, len(data)) {
		return nil, 0
	}
	return PutXORParity(dst, e.first[:e.firstLen], data), group
}

// ApplyReport changes the parity schedule at the next pair boundary. Only call
// it for feedback from the authenticated peer of this direction and session.
func (e *AdaptiveFECEncoder) ApplyReport(report AdaptiveFECReport, now time.Time) bool {
	if !report.valid() || e.lastComplete == 0 {
		return false
	}
	through := report.ThroughGroup
	if !e.wrapped && (through < adaptiveFECSampleGroups || through > e.lastComplete) {
		return false
	}
	if adaptiveFECGroupDistance(through, e.lastComplete) > math.MaxUint32/2 {
		return false
	}
	if e.lastReport != 0 {
		progression := adaptiveFECGroupDistance(e.lastReport, through)
		if progression == 0 || progression > math.MaxUint32/2 {
			return false
		}
	}
	e.lastReport, e.lastFeedback = through, now
	lostPercent := 100 * uint32(report.Lost)
	switch {
	case lostPercent >= 7*uint32(report.Expected):
		e.spacing = 1
	case lostPercent >= 3*uint32(report.Expected):
		e.spacing = 2
	case lostPercent >= uint32(report.Expected):
		e.spacing = 4
	default:
		e.spacing = 0
	}
	return true
}

// ResetFeedback clears the old receiver's report after a peer restart. Original
// numbering remains continuous while this sending session is alive.
func (e *AdaptiveFECEncoder) ResetFeedback() {
	e.lastReport, e.lastFeedback = 0, time.Time{}
	e.spacing, e.protect = 0, false
}

type adaptiveFECReceipt struct {
	group uint32
	mask  uint8
}

// AdaptiveFECLossTracker counts direct originals in a bounded rolling window.
// Each receive direction owns its tracker and serializes calls to Observe.
type AdaptiveFECLossTracker struct {
	start    uint32
	latest   uint32
	reported uint32
	receipts [128]adaptiveFECReceipt
}

// Observe records a directly received original, following frame authentication.
// Recovered shards and parity do not contribute to the loss estimate.
func (t *AdaptiveFECLossTracker) Observe(group uint32, shard byte) (AdaptiveFECReport, bool) {
	if group == 0 || shard > ShardData1 {
		return AdaptiveFECReport{}, false
	}
	if t.latest == 0 {
		t.start = group
	}
	ahead := adaptiveFECGroupDistance(t.latest, group)
	if t.latest == 0 || (ahead != 0 && ahead <= math.MaxUint32/2) {
		t.latest = group
	} else if adaptiveFECGroupDistance(group, t.latest) >= adaptiveFECSampleGroups+adaptiveFECReorderGroups {
		return AdaptiveFECReport{}, false
	}

	receipt := &t.receipts[group%uint32(len(t.receipts))]
	if receipt.group != group {
		*receipt = adaptiveFECReceipt{group: group}
	}
	receipt.mask |= 1 << shard

	if t.reported == 0 && adaptiveFECGroupDistance(t.start, t.latest) < adaptiveFECSampleGroups+adaptiveFECReorderGroups-1 {
		return AdaptiveFECReport{}, false
	}
	through := adaptiveFECGroupBefore(t.latest, adaptiveFECReorderGroups)
	if t.reported != 0 && adaptiveFECGroupDistance(t.reported, through) < adaptiveFECReportInterval {
		return AdaptiveFECReport{}, false
	}

	lost := uint16(adaptiveFECSampleOriginals)
	for offset := range uint32(adaptiveFECSampleGroups) {
		sampleGroup := adaptiveFECGroupBefore(through, offset)
		sample := &t.receipts[sampleGroup%uint32(len(t.receipts))]
		if sample.group == sampleGroup {
			lost -= uint16(bits.OnesCount8(sample.mask))
		}
	}
	t.reported = through
	return AdaptiveFECReport{ThroughGroup: through, Expected: adaptiveFECSampleOriginals, Lost: lost}, true
}

// AdaptiveFECReceiver recovers one missing original per protected pair and
// prevents a late original from delivering a second copy. Calls are serialized
// per receive direction and use authenticated data and parity.
type AdaptiveFECReceiver struct {
	decoder FECDecoder
	latest  uint32
	seen    [128]adaptiveFECReceipt
}

func (r *AdaptiveFECReceiver) accept(group uint32, shard byte) bool {
	slot := &r.seen[group%uint32(len(r.seen))]
	if slot.group != group {
		*slot = adaptiveFECReceipt{group: group}
	}
	bit := uint8(1 << shard)
	if slot.mask&bit != 0 {
		return false
	}
	slot.mask |= bit
	return true
}

func (r *AdaptiveFECReceiver) age(group uint32) uint32 {
	if ahead := adaptiveFECGroupDistance(r.latest, group); r.latest == 0 || (ahead != 0 && ahead <= math.MaxUint32/2) {
		r.latest = group
		return 0
	}
	return adaptiveFECGroupDistance(group, r.latest)
}

// OnData reports whether to deliver the original and returns any recovered data.
// The recovered slice is valid until the next call.
func (r *AdaptiveFECReceiver) OnData(group uint32, shard byte, payload []byte) (bool, []byte) {
	if group == 0 || shard > ShardData1 {
		return false, nil
	}
	age := r.age(group)
	if age >= uint32(len(r.seen))-1 || !r.accept(group, shard) {
		return false, nil
	}
	if age >= fecSlots-1 {
		return true, nil
	}
	if recovered := r.decoder.OnData(group, shard, payload); recovered != nil && r.accept(group, shard^1) {
		return true, recovered
	}
	return true, nil
}

// OnParity returns a recovered original, if one can be delivered.
func (r *AdaptiveFECReceiver) OnParity(group uint32, parity []byte) []byte {
	if group == 0 || len(parity) < 4 || len(parity) > fecMaxParitySize {
		return nil
	}
	first := int(binary.BigEndian.Uint16(parity[:2]))
	second := int(binary.BigEndian.Uint16(parity[2:4]))
	if max(first, second) != len(parity)-4 || r.age(group) >= fecSlots-1 {
		return nil
	}
	recovered, shard := r.decoder.onParity(group, parity)
	if recovered != nil && r.accept(group, shard) {
		return recovered
	}
	return nil
}

// Adaptive groups form a ring that skips zero.
func adaptiveFECGroupDistance(from, to uint32) uint32 {
	if to >= from {
		return to - from
	}
	return math.MaxUint32 - from + to
}

func adaptiveFECGroupBefore(group, count uint32) uint32 {
	if group > count {
		return group - count
	}
	return math.MaxUint32 - (count - group)
}
