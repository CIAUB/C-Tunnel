package l4

import (
	"encoding/binary"
	"time"

	"ctunnel/pkg/dpi"
)

const (
	quicFECData = iota
	quicFECParity
	quicFECLossReport

	quicFECHeader     = 6 // type, group (uint32), shard
	quicFECMaxPayload = 1120
)

type quicFEC struct {
	loss     dpi.AdaptiveFECLossTracker
	decoder  dpi.AdaptiveFECReceiver
	feedback chan dpi.AdaptiveFECReport
	reports  chan dpi.AdaptiveFECReport
}

func newQUICFEC() *quicFEC {
	return &quicFEC{
		feedback: make(chan dpi.AdaptiveFECReport, 4),
		reports:  make(chan dpi.AdaptiveFECReport, 4),
	}
}

func deliverQUICFEC(frame []byte, group uint32, deliver func([]byte)) {
	if len(frame) >= quicFECHeader+quicFlowHeaderSize && frame[0] == quicFECData &&
		binary.BigEndian.Uint32(frame[1:5]) == group && frame[5] <= dpi.ShardData1 {
		deliver(frame[quicFECHeader:])
	}
}

func (f *quicFEC) receive(frame []byte, deliver func([]byte)) {
	if len(frame) == 0 {
		return
	}
	if frame[0] == quicFECLossReport {
		if report, ok := dpi.ParseAdaptiveFECReport(frame[1:]); ok {
			select {
			case f.reports <- report:
			default:
			}
		}
		return
	}
	if len(frame) < quicFECHeader {
		return
	}
	group := binary.BigEndian.Uint32(frame[1:5])
	if group == 0 {
		return
	}
	switch frame[0] {
	case quicFECData:
		if len(frame) < quicFECHeader+quicFlowHeaderSize || frame[5] > dpi.ShardData1 {
			return
		}
		if report, ok := f.loss.Observe(group, frame[5]); ok {
			select {
			case f.feedback <- report:
			default:
			}
		}
		original, recovered := f.decoder.OnData(group, frame[5], frame)
		if original {
			deliver(frame[quicFECHeader:])
		}
		deliverQUICFEC(recovered, group, deliver)
	case quicFECParity:
		if frame[5] == dpi.ShardParity {
			deliverQUICFEC(f.decoder.OnParity(group, frame[quicFECHeader:]), group, deliver)
		}
	}
}

func (f *quicFEC) transmit(queue <-chan []byte, done <-chan struct{}, send func([]byte) bool) {
	var encoder dpi.AdaptiveFECEncoder
	var original, parity [quicMaxPacket]byte
	for {
		select {
		case <-done:
			return
		case report := <-f.reports:
			encoder.ApplyReport(report, time.Now())
		case report := <-f.feedback:
			var control [1 + dpi.AdaptiveFECReportSize]byte
			control[0] = quicFECLossReport
			send(report.AppendTo(control[:1]))
		case data := <-queue:
			group, shard := encoder.Next(time.Now())
			original[0], original[5] = quicFECData, shard
			binary.BigEndian.PutUint32(original[1:5], group)
			frame := original[:quicFECHeader+copy(original[quicFECHeader:], data)]
			if !send(frame) {
				continue
			}
			if recovery, pg := encoder.Commit(frame, parity[quicFECHeader:]); len(recovery) != 0 {
				parity[0], parity[5] = quicFECParity, dpi.ShardParity
				binary.BigEndian.PutUint32(parity[1:5], pg)
				send(parity[:quicFECHeader+len(recovery)])
			}
		}
	}
}
