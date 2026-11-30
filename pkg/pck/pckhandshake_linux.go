//go:build linux

package pck

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pckHandshakeTimeout = 5 * time.Second
	pckHandshakeRetry   = 500 * time.Millisecond
	pckHandshakePackets = 16
	pckPeerIdle         = 2 * time.Minute
	pckSequenceWindow   = 64 << 20
)

type pckHandshake struct {
	localISN  uint32
	remoteISN uint32
	started   time.Time
	lastRX    time.Time
	ready     bool
	replied   bool
	pending   [][]byte
	reopen    *pckPeer
}

func pckHandshakePayloadLimit(mtu int) int {
	if mtu <= 0 || mtu > 65535 {
		mtu = 65535
	}
	return max(0, mtu-pckOverhead)
}

func pckHandshakePeer(addr *net.UDPAddr, now time.Time) *pckPeer {
	var random [4]byte
	rand.Read(random[:])
	isn := binary.BigEndian.Uint32(random[:])
	return &pckPeer{
		addr:      addr,
		seq:       isn + 1, // SYN occupies a sequence number
		used:      now.UnixNano(),
		handshake: pckHandshake{localISN: isn, started: now},
	}
}

func handshakePeerKey(dst *net.UDPAddr) pckPeerKey {
	return pckPeerKey{ip: [4]byte(dst.IP.To4()), port: uint16(dst.Port)}
}

func (c *pckConn) handshakePeerAllowed(dst *net.UDPAddr) bool {
	if dst.Port <= 0 || dst.Port > 65535 || !pckUnicastIPv4(dst.IP) {
		return false
	}
	if c.peerIP != nil && !dst.IP.Equal(c.peerIP) {
		return false
	}
	return c.server || dst.Port == int(c.port)
}

func (c *pckConn) writeHandshaken(data []byte, dst *net.UDPAddr) (int, error) {
	c.linkMu.RLock()
	deadline := c.writeDeadline
	c.linkMu.RUnlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if !c.handshakePeerAllowed(dst) {
		return 0, net.InvalidAddrError("pck: TCP handshake destination is outside the configured peer endpoint")
	}
	if len(data) > pckHandshakePayloadLimit(c.IfaceMTU()) {
		return 0, fmt.Errorf("pck: payload exceeds the IPv4 carrier MTU: %w", unix.EMSGSIZE)
	}
	if len(data) == 0 {
		return 0, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	key := handshakePeerKey(dst)
	p := c.peers[key]
	now := time.Now()
	if !c.server && p != nil && p.handshake.ready && now.Sub(p.handshake.lastRX) >= pckPeerIdle {
		p = nil
	}
	if p == nil {
		if c.server {
			return 0, fmt.Errorf("pck: peer has not completed the TCP handshake")
		}
		// Keep the initiating datagram for transports which do not retransmit.
		p = pckHandshakePeer(&net.UDPAddr{IP: bytes.Clone(dst.IP.To4()), Port: dst.Port}, now)
		if _, err := c.sendSegment(p.addr, p.handshake.localISN, 0, 0, FlagSYN, nil); err != nil {
			return 0, err
		}
		c.peers[key] = p
		go c.retryPckHandshake(key, p)
	}
	if p.handshake.ready {
		return c.sendPckData(p, data)
	}
	if c.server {
		return 0, fmt.Errorf("pck: peer has not completed the TCP handshake")
	}
	if len(p.handshake.pending) == pckHandshakePackets {
		return 0, fmt.Errorf("pck: pending TCP handshake datagram queue is full: %w", unix.ENOBUFS)
	}
	p.handshake.pending = append(p.handshake.pending, bytes.Clone(data))
	return len(data), nil
}

func (c *pckConn) retryPckHandshake(key pckPeerKey, p *pckPeer) {
	tick := time.NewTicker(pckHandshakeRetry)
	defer tick.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-tick.C:
			c.mu.Lock()
			if c.closed.Load() || c.peers[key] != p || p.handshake.replied {
				c.mu.Unlock()
				return
			}
			if now.Sub(p.handshake.started) >= pckHandshakeTimeout {
				if !p.handshake.ready {
					delete(c.peers, key)
				}
				c.mu.Unlock()
				return
			}
			if p.handshake.ready {
				_, _ = c.sendSegment(p.addr, p.handshake.localISN+1, p.handshake.remoteISN+1, p.lastTS, FlagACK, nil)
			} else {
				_, _ = c.sendSegment(p.addr, p.handshake.localISN, 0, 0, FlagSYN, nil)
			}
			c.mu.Unlock()
		}
	}
}

func (c *pckConn) sendPckData(p *pckPeer, data []byte) (int, error) {
	n, err := c.sendSegment(p.addr, p.seq, p.ack, p.lastTS, FlagPSH|FlagACK, data)
	p.seq += uint32(n)
	p.sent = true
	p.used = time.Now().UnixNano()
	return n, err
}

func (c *pckConn) acceptHandshaken(seg pckSegment, localIP net.IP) ([]byte, *net.UDPAddr, bool) {
	addr := &net.UDPAddr{IP: seg.SrcIP, Port: int(seg.SrcPort)}
	if seg.moreFragments || !seg.DstIP.Equal(localIP) || !c.handshakePeerAllowed(addr) ||
		(seg.SrcPort == c.local && seg.SrcIP.Equal(localIP)) {
		return nil, nil, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return nil, nil, false
	}

	now := time.Now()
	p, allow := c.acceptPckHandshake(seg, addr, now)
	if !allow || len(seg.Payload) == 0 {
		return nil, nil, false
	}
	seqDistance := int32(seg.Seq - p.ack)
	ackDistance := int32(p.seq - seg.Ack)
	if seqDistance < -pckSequenceWindow || seqDistance > pckSequenceWindow ||
		ackDistance < 0 || ackDistance > pckSequenceWindow {
		return nil, nil, false
	}
	p.handshake.replied = true
	p.handshake.lastRX = now
	// A gap can be a lost datagram. The upper protocol handles retransmission
	// and reordering, so the ACK advances to the highest end seen on the wire.
	if next := seg.Seq + uint32(len(seg.Payload)); int32(next-p.ack) > 0 {
		p.ack = next
	}
	p.lastTS = seg.TSVal
	p.used = now.UnixNano()
	return seg.Payload, p.addr, true
}

// acceptPckHandshake handles control segments and reports whether data may pass.
// The caller holds c.mu across transition and transmit, so queued payload follows
// the final ACK even when other goroutines are writing to the packet carrier.
func (c *pckConn) acceptPckHandshake(seg pckSegment, addr *net.UDPAddr, now time.Time) (*pckPeer, bool) {
	key := handshakePeerKey(addr)
	p := c.peers[key]
	if c.server && seg.Flags == FlagSYN && seg.Ack == 0 && len(seg.Payload) == 0 {
		if p == nil || (!p.handshake.ready && now.Sub(p.handshake.started) >= pckHandshakeTimeout) {
			if p == nil && len(c.peers) >= pckMaxPeers {
				c.evictLocked()
			}
			p = pckSynReceived(addr, seg.Seq, now)
			c.peers[key] = p
		} else if p.handshake.ready && seg.Seq != p.handshake.remoteISN {
			// A restarted dialer can reuse its source port. Keep the old flow
			// until the new SYN's sender answers a fresh sequence challenge.
			if r := p.handshake.reopen; r == nil || now.Sub(r.handshake.started) >= pckHandshakeTimeout {
				p.handshake.reopen = pckSynReceived(addr, seg.Seq, now)
			}
			p = p.handshake.reopen
		}
		if seg.Seq == p.handshake.remoteISN && (!p.handshake.ready || now.Sub(p.handshake.started) < pckHandshakeTimeout) {
			_, _ = c.sendSegment(addr, p.handshake.localISN, seg.Seq+1, seg.TSVal, FlagSYN|FlagACK, nil)
		}
		return nil, false
	}
	if p == nil || (!p.handshake.ready && now.Sub(p.handshake.started) >= pckHandshakeTimeout) {
		return nil, false
	}

	if !c.server && seg.Flags == FlagSYN|FlagACK && len(seg.Payload) == 0 && seg.Ack == p.handshake.localISN+1 {
		if p.handshake.ready && (seg.Seq != p.handshake.remoteISN || now.Sub(p.handshake.started) >= pckHandshakeTimeout) {
			return nil, false
		}
		if _, err := c.sendSegment(addr, p.handshake.localISN+1, seg.Seq+1, seg.TSVal, FlagACK, nil); err != nil {
			return nil, false
		}
		if !p.handshake.ready {
			p.handshake.remoteISN = seg.Seq
			p.ack = seg.Seq + 1
			p.lastTS = seg.TSVal
			p.handshake.ready = true
			p.handshake.lastRX = now
			for _, data := range p.handshake.pending {
				_, _ = c.sendPckData(p, data)
			}
			p.handshake.pending = nil
		}
		return nil, false
	}

	if seg.Flags != FlagACK && seg.Flags != FlagPSH|FlagACK {
		return nil, false
	}
	if c.server && p.handshake.ready {
		if r := p.handshake.reopen; r != nil && now.Sub(r.handshake.started) < pckHandshakeTimeout &&
			seg.Ack == r.handshake.localISN+1 && seg.Seq == r.handshake.remoteISN+1 {
			p = r
			c.peers[key] = p
		}
	}
	if !p.handshake.ready {
		if !c.server || seg.Ack != p.handshake.localISN+1 {
			return nil, false
		}
		if seg.Seq != p.handshake.remoteISN+1 {
			// If the last ACK and first datagram were lost, remind the client
			// of the handshake. Only a correctly numbered final ACK opens it.
			if len(seg.Payload) > 0 && int32(seg.Seq-p.ack) > 0 {
				_, _ = c.sendSegment(addr, p.handshake.localISN, p.ack, seg.TSVal, FlagSYN|FlagACK, nil)
			}
			return nil, false
		}
		p.handshake.ready = true
		p.handshake.lastRX = now
		p.used = now.UnixNano()
	}
	return p, true
}

func pckSynReceived(addr *net.UDPAddr, seq uint32, now time.Time) *pckPeer {
	p := pckHandshakePeer(addr, now)
	p.handshake.remoteISN = seq
	p.ack = seq + 1
	return p
}
