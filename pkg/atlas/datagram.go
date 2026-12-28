package atlas

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Only complete datagrams waiting for a local writer age against this limit.
// No deadline travels on the wire. Assembly and receipt use their own clocks.
const sendQueueTTL = 250 * time.Millisecond

// Both sockets queue handles, not copies of the payload. A close or expiry
// can reclaim a datagram even while a socket writer is blocked.
type outgoing struct {
	owner   *Stream
	buf     *reservation
	expires time.Time
}

func (st *Stream) reserveUDP(n int) bool {
	s := st.s
	if st.msgBytes+n > udpStreamLimit || s.stats.UDPQueuedBytes+uint64(n) > uint64(s.udpLimit) {
		s.stats.Backpressure++
		return false
	}
	st.msgBytes += n
	s.stats.UDPQueuedBytes += uint64(n)
	s.wakeMaintenance()
	return true
}

func (st *Stream) releaseUDP(n int) {
	st.msgBytes -= n
	st.s.stats.UDPQueuedBytes -= uint64(n)
}

// Expiry can release a payload early, but the queue still owns its
// handle. Only the consumer may recycle a handle after dequeueing.
var handles = sync.Pool{New: func() any { return new(outgoing) }}

func (m *outgoing) consume() *reservation {
	r := m.take()
	handles.Put(m)
	return r
}

func (m *outgoing) take() *reservation {
	st := m.owner
	if st == nil {
		return nil
	}
	b := m.buf
	delete(st.out, m)
	m.owner, m.buf = nil, nil
	st.releaseUDP(len(b.body))
	if expired(m.expires) {
		st.s.stats.Expired++
		b.recycle()
		return nil
	}
	return b
}

func (st *Stream) clearDatagrams() {
	for m := range st.out {
		if b := m.take(); b != nil {
			b.recycle()
		}
	}
	for i := range st.messages {
		if st.messages[i].charge != nil {
			st.messages[i].charge.recycle()
		}
	}
	if st.partialBuf != nil {
		st.partialBuf.recycle()
	}
	if st.currentUDP != nil {
		st.currentUDP.recycle()
	}
	st.releaseUDP(st.msgBytes)
	st.messages = nil
	st.partialBuf = nil
	st.currentUDP = nil
	st.partial = nil
}

func (st *Stream) expireMessages(now time.Time) {
	if st.partial != nil && !now.Before(st.partialExpiry) {
		st.skip = cap(st.partial) - len(st.partial)
		st.releaseUDP(cap(st.partial))
		st.partialBuf.recycle()
		st.partialBuf = nil
		st.partial = nil
		st.s.stats.Expired++
	}
	for len(st.messages) > 0 && !now.Before(st.messages[0].expires) {
		st.discardMessage()
		st.s.stats.Expired++
	}
	for m := range st.out {
		if !now.Before(m.expires) {
			m.take()
		}
	}
}

// WriteDatagram queues one unframed payload without waiting for stream credit.
// A full queue drops the message and updates Stats, preserving other flows.
func (st *Stream) WriteDatagram(p []byte) error {
	if len(p) > 65535 {
		return errors.New("atlas: datagram too large")
	}
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := st.writeErr(); err != nil {
		return err
	}
	size := len(p) + 2
	if len(st.out) >= 64 || !st.reserveUDP(size) {
		s.stats.Dropped++
		return nil
	}
	r := borrow(size)
	binary.BigEndian.PutUint16(r.body, uint16(len(p)))
	copy(r.body[2:], p)
	st.queueDatagram(r)
	return nil
}

// A split or batched Write must preserve record boundaries even when the
// budget is exhausted. Skip the entire rejected record, including later writes.
func (st *Stream) writeDatagrams(p []byte) int {
	n := len(p)
	for len(p) > 0 {
		if st.skip > 0 {
			size := min(st.skip, len(p))
			st.skip -= size
			p = p[size:]
			continue
		}
		if st.partial == nil {
			if !st.hasPrefix {
				st.prefix, st.hasPrefix = p[0], true
				p = p[1:]
				if len(p) == 0 {
					break
				}
			}
			size := int(st.prefix)<<8 | int(p[0])
			st.hasPrefix = false
			p = p[1:]
			if len(st.out) >= 64 || !st.reserveUDP(size+2) {
				st.s.stats.Dropped++
				st.skip = size
				continue
			}
			st.partialBuf = borrow(size + 2)
			st.partial = st.partialBuf.body[:2]
			st.partialExpiry = time.Now().Add(datagramTTL)
			binary.BigEndian.PutUint16(st.partial, uint16(size))
		}
		size := min(len(p), cap(st.partial)-len(st.partial))
		st.partial = append(st.partial, p[:size]...)
		p = p[size:]
		if len(st.partial) == cap(st.partial) {
			st.queueDatagram(st.partialBuf)
			st.partialBuf = nil
			st.partial = nil
		}
	}
	return n
}

func (st *Stream) queueDatagram(buf *reservation) {
	s := st.s
	m := handles.Get().(*outgoing)
	*m = outgoing{owner: st, buf: buf, expires: time.Now().Add(sendQueueTTL)}
	st.out[m] = struct{}{}
	f := frame{op: datagram, id: st.id, packet: m}
	if s.stats.UDPActive && st.ready && len(buf.body) <= maxPayload {
		select {
		case s.packets <- f:
			return
		default:
		}
	} else if len(s.queue) < queueHighWater {
		s.enqueue(f)
		return
	}
	if discarded := m.consume(); discarded != nil {
		discarded.recycle()
	}
	s.stats.Dropped++
}

func (st *Stream) receiveDatagram(f frame) {
	if int(binary.BigEndian.Uint16(f.body))+2 != len(f.body) {
		if f.charge != nil {
			f.charge.recycle()
		}
		st.s.stats.Dropped++
		return
	}
	for len(st.messages) > 0 && (len(st.messages) >= 32 || st.msgBytes+len(f.body) > udpStreamLimit) {
		st.discardMessage()
		st.s.stats.Dropped++
	}
	if !st.reserveUDP(len(f.body)) {
		if f.charge != nil {
			f.charge.recycle()
		}
		st.s.stats.Dropped++
		return
	}
	if f.charge == nil {
		f.charge = retain(f.body)
	}
	f.body = f.charge.body
	f.expires = time.Now().Add(datagramTTL)
	st.messages = append(st.messages, f)
	signal(st.readWake)
}

func (st *Stream) discardMessage() {
	m := st.popMessage()
	st.releaseUDP(len(m.body))
	m.charge.recycle()
}

func (st *Stream) popMessage() frame {
	f := st.messages[0]
	// A flow holds at most 32 entries. Retain the queue across bursts.
	n := copy(st.messages, st.messages[1:])
	st.messages[n] = frame{}
	st.messages = st.messages[:n]
	return f
}

func (st *Stream) nextDatagram() []byte {
	st.expireMessages(time.Now())
	if len(st.messages) == 0 {
		return nil
	}
	st.currentUDP = st.popMessage().charge
	return st.currentUDP.body
}
