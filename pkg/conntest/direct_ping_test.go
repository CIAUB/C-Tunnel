package conntest

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestDirectPingWaitsForEachSelectedMethod(t *testing.T) {
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	peer, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	client, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s := &session{udp: client, udpDst: peer.LocalAddr().(*net.UDPAddr), host: loopback.IP, token: make([]byte, tokenLen), ctl: make(chan []byte, 8)}
	go s.receive(client)
	go func() {
		var b [256]byte
		queries := map[byte]int{}
		for {
			n, from, err := peer.ReadFromUDP(b[:])
			if err != nil {
				return
			}
			o := len(ctlMagic)
			if n != o+8+tokenLen || b[o] != ctlPingRead {
				continue
			}
			idx := b[o+1]
			queries[idx]++
			got := Probes
			// Method 0 finishes first, method 1 has one late reply, and
			// method 2 really lost its final probe.
			if idx == 1 && queries[idx] == 1 || idx == 2 {
				got--
			}
			reply := binary.BigEndian.AppendUint64(b[:o+8], uint64(got)<<56)
			reply = append(reply, s.token...)
			_, _ = peer.WriteToUDP(reply, from)
		}
	}()
	deadline := time.Now().Add(replyWait)
	for idx, want := range []int{Probes, Probes, Probes - 1} {
		if got := int(uint64(s.directPingResult(t.Context(), idx, deadline)) >> 56); got != want {
			t.Fatalf("DIRECT method %d received %d, want %d", idx, got, want)
		}
	}
}
