package atlas

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"time"
)

const (
	initialFlight = (window + maxPayload - 1) / maxPayload // one stream window
	maxPayload    = 1152                                   // 8-byte packet number + tag + frame header stay under 1200
	probeEvery    = 60 * time.Millisecond
	pathTimeout   = 300 * time.Millisecond
)

// Both counters start at one. Key separation and a fresh exporter for every
// session keep nonce spaces disjoint, including across reconnects.
func trafficKeys(exporter []byte) (cipher.AEAD, cipher.AEAD) {
	derive := func(label string) cipher.AEAD {
		mac := hmac.New(sha256.New, exporter)
		mac.Write([]byte(label))
		block, err := aes.NewCipher(mac.Sum(nil))
		if err != nil {
			panic(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			panic(err)
		}
		return aead
	}
	return derive("atlas/v1/listener"), derive("atlas/v1/dialer")
}

type packetWindow struct {
	highest uint64
	seen    [4096]uint64
}

func (w *packetWindow) accept(seq uint64) bool {
	if seq == 0 || seq <= w.highest && w.highest-seq >= uint64(len(w.seen)) {
		return false
	}
	i := seq % uint64(len(w.seen))
	if w.seen[i] == seq {
		return false
	}
	w.seen[i] = seq
	w.highest = max(seq, w.highest)
	return true
}

// Copy under the session lock, then encrypt and write without it. A receipt
// may release the last recovery buffer reference as soon as the lock drops.
func (s *Session) stageUDP(dst []byte, f frame) []byte {
	switch f.op {
	case data:
		st := s.streams[f.id]
		if st == nil {
			return nil
		}
		p, ok := st.pending[f.off]
		if !ok {
			return nil
		}
		f.body = p.f.body
	case datagram:
		m := f.packet.consume()
		if m == nil {
			return nil
		}
		f.body = m.body
		defer m.recycle()
		if !s.stats.UDPActive {
			s.stats.Dropped++
			return nil
		}
	}
	if !s.enabled || !s.peer.IsValid() {
		return nil
	}
	s.stats.UDPBytes += uint64(len(f.body))
	return f.appendTo(dst)
}

func (s *Session) writeUDP() {
	p := newPackets(s.udp)
	var nonce [12]byte
	var seq uint64
	for {
		var first frame
		select {
		case <-s.done:
			return
		case first = <-s.probes:
		default:
			select {
			case <-s.done:
				return
			case first = <-s.probes:
			case first = <-s.packets:
			}
		}
		s.mu.Lock()
		peer := s.peer
		count := 0
		// One consumer. Only drain already queued packets, never wait to fill.
		available := min(sendBatch, 1+len(s.packets))
		for i := 0; i < available; i++ {
			if i > 0 {
				first = <-s.packets
			}
			if body := s.stageUDP(p.buf[count][8:8], first); body != nil {
				p.msg[count].N = len(body)
				count++
			}
		}
		s.mu.Unlock()
		for i := 0; i < count; i++ {
			seq++
			if seq == 0 {
				s.fail(errProtocol)
				return
			}
			buf := p.buf[i][:]
			binary.BigEndian.PutUint64(nonce[4:], seq)
			binary.BigEndian.PutUint64(buf[:8], seq)
			p.msg[i].Buffers[0] = s.seal.Seal(buf[:8], nonce[:], buf[8:8+p.msg[i].N], nil)
		}
		if lost := p.write(count, peer); lost > 0 {
			s.mu.Lock()
			s.stats.Dropped += lost
			s.mu.Unlock()
		}
	}
}

func (s *Session) readUDP() {
	p := newPackets(s.udp)
	p.enableGRO()
	var seqs packetWindow
	var nonce [12]byte
	var frames [batchSize]frame
	var sources [batchSize]netip.AddrPort
	for {
		n, err := p.read()
		if err != nil {
			return
		}
		count := 0
		for i := 0; i < n; i++ {
			size := p.msg[i].N
			src := p.source(i)
			from := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
			if from.Addr() != s.peerIP || size < 8+headerSize+s.open.Overhead() || size > wireSize {
				continue
			}
			buf := p.msg[i].Buffers[0][:size]
			copy(nonce[4:], buf[:8])
			b, err := s.open.Open(buf[8:8], nonce[:], buf[8:], nil)
			if err != nil || !seqs.accept(binary.BigEndian.Uint64(nonce[4:])) {
				continue
			}
			f, length, err := decode(b)
			if err != nil || length > maxPayload || len(b) != headerSize+length {
				continue
			}
			f.body = b[headerSize:]
			frames[count], sources[count] = f, from
			count++
		}
		if count == 0 {
			continue
		}
		s.mu.Lock()
		for i := 0; i < count && s.enabled && s.err == nil; i++ {
			s.handleUDP(frames[i], sources[i])
		}
		s.mu.Unlock()
	}
}

func (s *Session) handleUDP(f frame, from netip.AddrPort) {
	if !s.peer.IsValid() && f.op == ping {
		s.peer = from
	}
	if s.peer != from {
		return
	}
	switch f.op {
	case ping:
		select {
		case s.probes <- frame{op: pong, off: f.off}:
		default:
		}
	case pong:
		now := time.Now()
		if f.off <= s.lastEcho || f.off > uint64(now.Sub(s.since)) {
			return
		}
		sample := now.Sub(s.since) - time.Duration(f.off)
		if sample > time.Second {
			return
		}
		if s.rtt == 0 {
			s.rtt = sample
		} else {
			s.rtt = (7*s.rtt + sample) / 8
		}
		s.lastPong = now
		s.lastEcho = f.off
		s.unanswered = 0
		s.replies++
		if s.replies >= 2 {
			s.setActive(true)
		}
	case data, datagram:
		s.handle(f, true)
	}
}

// SetUDPEnabled controls whether this session may use the UDP path. Disabling
// immediately commits outstanding UDP ranges to TLS. Recovery requires probes.
func (s *Session) SetUDPEnabled(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enabled == enabled || s.err != nil {
		return
	}
	s.enabled = enabled
	s.replies = 0
	s.unanswered = 0
	s.lastEcho = uint64(time.Since(s.since))
	if !enabled {
		s.setActive(false)
	} else {
		s.wakeMaintenance()
	}
}

func (s *Session) setActive(active bool) {
	if s.stats.UDPActive == active {
		return
	}
	s.stats.UDPActive = active
	s.stats.Switches++
	s.success, s.cwnd = 0, initialFlight
	if !active {
		for _, st := range s.streams {
			for _, p := range st.pending {
				s.enqueue(p.f)
				s.stats.Retransmits++
			}
			st.releasePending()
			signal(st.writeWake)
		}
	}
}

// Called with mu held on enqueue. Only the first outstanding packet
// needs to rearm maintenance after the session went idle.
func (s *Session) wakeMaintenance() {
	if s.maintenanceIdle {
		s.maintenanceIdle = false
		signal(s.maintenanceWake)
	}
}

func (s *Session) maintain() {
	defer close(s.closed)
	defer func() {
		_ = s.udp.Close()
		_ = s.conn.SetDeadline(time.Now())
		_ = s.conn.Close()
	}()
	const repairEvery = 10 * time.Millisecond
	tick := time.NewTimer(repairEvery)
	defer tick.Stop()
	var next time.Time
	var previousBytes uint64
	for {
		select {
		case <-s.done:
			return
		case <-s.maintenanceWake:
			tick.Reset(repairEvery)
		case <-tick.C:
			now := time.Now()
			s.mu.Lock()
			if s.stats.UDPQueuedBytes != 0 {
				for _, st := range s.streams {
					st.expireMessages(now)
				}
			}
			if s.enabled && s.err == nil {
				total := s.stats.UDPBytes + s.stats.TCPBytes
				if total != previousBytes {
					s.unanswered = 0
				}
				if !now.Before(next) && s.peer.IsValid() {
					select {
					case s.probes <- frame{op: ping, off: uint64(now.Sub(s.since))}:
					default:
					}
					// Stretch probe cadence on a quiet, responsive path while staying
					// below pathTimeout, and exponentially back off when UDP is blocked
					// or unresponsive. Any pong, traffic, or re-enable resets to probeEvery.
					interval := probeEvery
					if s.stats.UDPActive && total == previousBytes && s.flight == 0 &&
						s.stats.UDPQueuedBytes == 0 && now.Sub(s.lastPong) < 2*probeEvery {
						interval = min(4*probeEvery, pathTimeout-probeEvery)
					} else if !s.stats.UDPActive && s.unanswered >= 3 {
						shift := min(s.unanswered-2, 6)
						interval = min(probeEvery<<shift, 2*time.Second)
					}
					if !s.stats.UDPActive {
						s.unanswered++
					}
					previousBytes = total
					next = now.Add(interval)
				}
				if now.Sub(s.lastPong) >= pathTimeout {
					s.replies = 0
					s.setActive(false)
				}
				if s.flight > 0 {
					s.repair(now)
				}
			}
			delay := repairEvery
			s.maintenanceIdle = s.flight == 0 && s.stats.UDPQueuedBytes == 0
			if s.maintenanceIdle {
				delay = probeEvery
				if next.After(now) {
					delay = next.Sub(now)
				}
				// Slower probes must never delay failover to TLS.
				if s.stats.UDPActive {
					delay = min(delay, pathTimeout-now.Sub(s.lastPong))
				}
			}
			s.mu.Unlock()
			tick.Reset(delay)
		}
	}
}

// Only ranges lacking a delivery receipt need a repair. TCP guarantees delivery
// of that repair even if the primary path disappears entirely during recovery.
func (s *Session) repair(now time.Time) {
	timeout := max(50*time.Millisecond, 2*s.rtt)
	for _, st := range s.streams {
		for off, p := range st.pending {
			if now.Sub(p.sent) < timeout {
				continue
			}
			delete(st.pending, off)
			s.flight--
			s.stats.Retransmits++
			s.enqueue(p.f)
			if now.Sub(s.lastLoss) >= timeout {
				s.cwnd = max(8, s.cwnd/2)
				s.success = 0
				s.lastLoss = now
			}
		}
	}
	if s.flight < s.cwnd {
		s.wakeWriters()
	}
}
