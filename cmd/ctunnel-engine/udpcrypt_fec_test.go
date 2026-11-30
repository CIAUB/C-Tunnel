package main

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"ctunnel/pkg/crypto"
	"ctunnel/pkg/dpi"
)

func TestAdaptiveFECUDPAuthenticatedRecovery(t *testing.T) {
	tx, err := crypto.NewFastAEAD("test secret", "iran>kharej|adaptive-fec-v1")
	if err != nil {
		t.Fatal(err)
	}
	rx, err := crypto.NewFastAEAD("test secret", "iran>kharej|adaptive-fec-v1")
	if err != nil {
		t.Fatal(err)
	}

	sender := udpTunnel{tx: tx}
	receiver := udpTunnel{rx: rx, adaptiveFEC: &udpAdaptiveFEC{epoch: 7}}
	peer := netip.MustParseAddrPort("127.0.0.1:12345")
	plainBuf := make([]byte, 512)
	var received [][]byte
	open := func(wire []byte) {
		receiver.receiveAdaptiveFEC(wire, peer, plainBuf, func(p []byte) {
			received = append(received, bytes.Clone(p))
		})
	}
	seal := func(epoch uint64, group uint32, shard byte, data []byte) []byte {
		plain := make([]byte, adaptiveFECEpochSize, adaptiveFECEpochSize+len(data))
		putAdaptiveFECEpoch(plain, epoch)
		return sender.sealAdaptiveFEC(make([]byte, 512), append(plain, data...), group, shard)
	}

	first, second := []byte("first packet"), []byte("second")
	parity := dpi.PutXORParity(make([]byte, 32), first, second)
	original := seal(100, 1, dpi.ShardData0, first)
	forged := bytes.Clone(original)
	forged[4] = dpi.ShardData1
	open(forged)
	if len(received) != 0 || receiver.adaptiveFEC.peerEpoch != 0 {
		t.Fatalf("mutated shard affected receiver state")
	}
	open(seal(100, 1, dpi.ShardParity, parity))
	open(original)
	open(seal(100, 1, dpi.ShardData1, second))
	if len(received) != 2 || !bytes.Equal(received[0], first) || !bytes.Equal(received[1], second) {
		t.Fatalf("received %q, want original and one recovery", received)
	}

	newOriginal := []byte("new epoch")
	open(seal(101, 1, dpi.ShardData0, newOriginal))
	open(seal(100, 2, dpi.ShardData0, first))
	if len(received) != 3 || !bytes.Equal(received[2], newOriginal) || receiver.adaptiveFEC.peerEpoch != 101 {
		t.Fatalf("old epoch affected delivery: epoch=%d packets=%q", receiver.adaptiveFEC.peerEpoch, received)
	}

	enc := &receiver.adaptiveFEC.enc
	now := time.Now()
	parityBuf := make([]byte, 32)
	for range 128 {
		enc.Next(now)
		enc.Commit(first, parityBuf)
	}
	report := dpi.AdaptiveFECReport{ThroughGroup: 64, Expected: 128, Lost: 9}
	var targetEpoch [adaptiveFECEpochSize]byte
	putAdaptiveFECEpoch(targetEpoch[:], 8)
	open(seal(101, 0, dpi.ShardData0, report.AppendTo(targetEpoch[:])))
	for range 2 {
		enc.Next(now)
		if parity, _ := enc.Commit(first, parityBuf); parity != nil {
			t.Fatal("feedback for a different epoch enabled parity")
		}
	}
	putAdaptiveFECEpoch(targetEpoch[:], 7)
	open(seal(101, 0, dpi.ShardData0, report.AppendTo(targetEpoch[:])))
	enc.Next(time.Now())
	enc.Commit(first, parityBuf)
	enc.Next(time.Now())
	if parity, _ := enc.Commit(first, parityBuf); parity == nil {
		t.Fatal("authenticated feedback did not enable parity")
	}
	if len(received) != 3 {
		t.Fatalf("feedback was delivered to tunnel device: %q", received)
	}
}
