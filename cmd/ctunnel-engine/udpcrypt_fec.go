package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"ctunnel/pkg/dpi"
)

const (
	adaptiveFECWireVersion = 1
	adaptiveFECEpochSize   = 8
	adaptiveFECHeaderSize  = 8
	adaptiveFECReportBody  = adaptiveFECEpochSize + dpi.AdaptiveFECReportSize
)

type udpAdaptiveFEC struct {
	mu        sync.Mutex // serializes encoder use and authenticated peer changes
	epoch     uint64
	peerEpoch uint64
	enc       dpi.AdaptiveFECEncoder

	// The FEC profiles use one reader, which owns the receive state.
	receiver dpi.AdaptiveFECReceiver
	loss     dpi.AdaptiveFECLossTracker
}

func putAdaptiveFECEpoch(dst []byte, epoch uint64) {
	binary.BigEndian.PutUint64(dst, epoch)
}

func (t *udpTunnel) sealAdaptiveFEC(wire, plain []byte, group uint32, shard byte) []byte {
	dpi.PutRUDPHeader(wire[:adaptiveFECHeaderSize], group, shard, 0)
	wire[5] = adaptiveFECWireVersion
	// The header length describes the sealed payload and is checked separately.
	sealed := t.tx.SealWithAAD(wire[adaptiveFECHeaderSize:adaptiveFECHeaderSize], plain, t.cfg.padding, wire[:6])
	binary.BigEndian.PutUint16(wire[6:8], uint16(len(sealed)))
	return wire[:adaptiveFECHeaderSize+len(sealed)]
}

func (t *udpTunnel) adaptiveDeviceToNet(dev *os.File) error {
	a := t.adaptiveFEC
	plain := make([]byte, adaptiveFECEpochSize+maxPacket)
	parity := make([]byte, adaptiveFECEpochSize+maxPacket+4)
	wire := make([]byte, adaptiveFECHeaderSize+len(parity)+512)
	putAdaptiveFECEpoch(plain, a.epoch)
	putAdaptiveFECEpoch(parity, a.epoch)
	for {
		n, err := dev.Read(plain[adaptiveFECEpochSize:])
		if err != nil {
			return fmt.Errorf("read %s: %w", t.cfg.dev, err)
		}
		a.mu.Lock()
		peer, ok := t.loadPeerAP()
		if !ok {
			a.mu.Unlock()
			continue
		}
		group, shard := a.enc.Next(time.Now())
		out := t.sealAdaptiveFEC(wire, plain[:adaptiveFECEpochSize+n], group, shard)
		if _, err := t.conn.WriteToUDPAddrPort(out, peer); err != nil {
			a.mu.Unlock()
			continue
		}
		p, parityGroup := a.enc.Commit(plain[adaptiveFECEpochSize:adaptiveFECEpochSize+n], parity[adaptiveFECEpochSize:])
		a.mu.Unlock()
		if p != nil {
			out = t.sealAdaptiveFEC(wire, parity[:adaptiveFECEpochSize+len(p)], parityGroup, dpi.ShardParity)
			_, _ = t.conn.WriteToUDPAddrPort(out, peer)
		}
	}
}

func (t *udpTunnel) receiveAdaptiveFEC(wire []byte, source netip.AddrPort, plainBuf []byte, deliver func([]byte)) {
	group, shard, sealed, err := dpi.ParseRUDPHeader(wire)
	if err != nil || wire[5] != adaptiveFECWireVersion || len(wire) != adaptiveFECHeaderSize+len(sealed) {
		return
	}
	plain, err := t.rx.OpenWithAAD(plainBuf, sealed, wire[:6])
	if err != nil || len(plain) < adaptiveFECEpochSize {
		return
	}
	epoch := binary.BigEndian.Uint64(plain[:adaptiveFECEpochSize])
	body := plain[adaptiveFECEpochSize:]
	if epoch == 0 || (group != 0 && len(body) == 0) {
		return
	}
	if shard == dpi.ShardParity && len(body) < 4 {
		return
	}

	a := t.adaptiveFEC
	var report dpi.AdaptiveFECReport
	if group == 0 {
		if shard != dpi.ShardData0 {
			return
		}
		switch len(body) {
		case 0: // Keepalive.
		case adaptiveFECReportBody:
			if binary.BigEndian.Uint64(body[:adaptiveFECEpochSize]) != a.epoch {
				return
			}
			var ok bool
			report, ok = dpi.ParseAdaptiveFECReport(body[adaptiveFECEpochSize:])
			if !ok {
				return
			}
		default:
			return
		}
	}
	a.mu.Lock()
	if epoch < a.peerEpoch {
		a.mu.Unlock()
		return
	}
	if epoch != a.peerEpoch {
		a.peerEpoch = epoch
		a.enc.ResetFeedback()
		a.receiver = dpi.AdaptiveFECReceiver{}
		a.loss = dpi.AdaptiveFECLossTracker{}
	}
	t.followPeer(source)
	if report.ThroughGroup != 0 {
		a.enc.ApplyReport(report, time.Now())
	}
	a.mu.Unlock()

	switch {
	case group == 0:
		return
	case shard == dpi.ShardParity:
		if recovered := a.receiver.OnParity(group, body); len(recovered) > 0 {
			deliver(recovered)
		}
	default:
		feedback, shouldReport := a.loss.Observe(group, shard)
		original, recovered := a.receiver.OnData(group, shard, body)
		if original {
			deliver(body)
		}
		if len(recovered) > 0 {
			deliver(recovered)
		}
		if shouldReport {
			t.sendAdaptiveFECReport(source, epoch, feedback)
		}
	}
}

func (t *udpTunnel) sendAdaptiveFECReport(peer netip.AddrPort, peerEpoch uint64, report dpi.AdaptiveFECReport) {
	var plain [adaptiveFECEpochSize + adaptiveFECReportBody]byte
	putAdaptiveFECEpoch(plain[:], t.adaptiveFEC.epoch)
	putAdaptiveFECEpoch(plain[adaptiveFECEpochSize:], peerEpoch)
	payload := report.AppendTo(plain[:2*adaptiveFECEpochSize])
	var wire [512]byte
	out := t.sealAdaptiveFEC(wire[:], payload, 0, dpi.ShardData0)
	_, _ = t.conn.WriteToUDPAddrPort(out, peer)
}
