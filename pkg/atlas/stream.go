package atlas

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Stream is a duplex byte stream. One peer closing its write half does not
// affect the other direction. Only the application can switch to datagrams.
type Stream struct {
	s                               *Session
	id                              uint32
	readMu, writeMu                 sync.Mutex
	readWake, writeWake             chan struct{}
	rd, wd                          time.Time
	readTimer, writeTimer           *time.Timer
	ready, fin, cumulative          bool
	writeClosed, closed, peerClosed bool

	read, end, sent, consumed uint64
	ledger                    []*reservation
	head                      int
	pending                   map[uint64]piece
	in                        map[uint64]*reservation
	current                   []byte
	currentTCP                *reservation
	currentUDP                *reservation
	rxUsed                    int

	datagrams     bool
	messages      []frame
	msgBytes      int
	partial       []byte
	partialBuf    *reservation
	partialExpiry time.Time
	prefix        byte
	hasPrefix     bool
	skip          int
	out           map[*outgoing]struct{}
}

type piece struct {
	f    frame
	sent time.Time
}

func (st *Stream) LocalAddr() net.Addr  { return st.s.conn.LocalAddr() }
func (st *Stream) RemoteAddr() net.Addr { return st.s.conn.RemoteAddr() }
func (st *Stream) SetReadDeadline(t time.Time) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	st.rd = t
	signal(st.readWake)
	return nil
}
func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	st.wd = t
	signal(st.writeWake)
	return nil
}
func (st *Stream) SetDeadline(t time.Time) error {
	st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func expired(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

func (st *Stream) wait(wake <-chan struct{}, deadline time.Time, timer **time.Timer) {
	st.s.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		if *timer == nil {
			*timer = time.NewTimer(time.Until(deadline))
		} else {
			(*timer).Reset(time.Until(deadline))
		}
		timeout = (*timer).C
	}
	select {
	case <-wake:
	case <-timeout:
	case <-st.s.done:
	}
	if timeout != nil {
		(*timer).Stop()
	}
	st.s.mu.Lock()
}

func (st *Stream) receive(f frame) {
	if f.off < st.read || (f.off == st.read && st.currentTCP != nil) || st.in[f.off] != nil {
		if f.charge != nil {
			f.charge.recycle()
		}
		return
	}
	n := uint64(len(f.body))
	if f.off-st.read > window-n || len(st.in) >= maxFrames || st.rxUsed+len(f.body) > window || st.s.rxUsed+len(f.body) > tcpLimit || (st.fin && f.off+n > st.end) {
		if f.charge != nil {
			f.charge.recycle()
		}
		st.s.failLocked(errProtocol)
		return
	}
	st.rxUsed += len(f.body)
	st.s.rxUsed += len(f.body)
	if f.charge == nil {
		f.charge = retain(f.body)
	}
	st.in[f.off] = f.charge
	if f.off == st.read {
		signal(st.readWake)
	}
}

func (st *Stream) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	st.readMu.Lock()
	defer st.readMu.Unlock()
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for {
		if st.closed {
			return 0, net.ErrClosed
		}
		if total == 0 && expired(st.rd) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(st.current) == 0 {
			if p := st.in[st.read]; p != nil {
				st.current = p.body
				st.currentTCP = p
				delete(st.in, st.read)
			} else if st.datagrams {
				st.current = st.nextDatagram()
			}
		}
		if len(st.current) > 0 {
			n := copy(b[total:], st.current)
			total += n
			st.current = st.current[n:]
			if len(st.current) > 0 {
				return total, nil
			}
			st.current = nil
			if st.currentUDP != nil {
				st.releaseUDP(len(st.currentUDP.body))
				st.currentUDP.recycle()
				st.currentUDP = nil
				return total, nil
			}
			size := len(st.currentTCP.body)
			st.currentTCP.recycle()
			st.currentTCP = nil
			st.read += uint64(size)
			s.rxUsed -= size
			st.rxUsed -= size
			st.returnCredit()
			// Never delay an available read waiting for a missing range.
			if total == len(b) || st.in[st.read] == nil || st.datagrams {
				return total, nil
			}
			continue
		}
		if st.fin && st.end == st.read {
			return 0, io.EOF
		}
		if s.err != nil {
			return 0, s.err
		}
		st.wait(st.readWake, st.rd, &st.readTimer)
	}
}

// Adjacent credits describe one contiguous range. Never merge across a
// lifecycle event or when talking to a peer that expects per-frame credit.
func (st *Stream) returnCredit() {
	s := st.s
	if n := len(s.queue); st.cumulative && n != 0 {
		last := &s.queue[n-1]
		if last.op == credit && last.id == st.id {
			last.off = st.read
			return
		}
	}
	s.enqueue(frame{op: credit, id: st.id, off: st.read})
}

func (st *Stream) writeErr() error {
	if st.closed || st.writeClosed || st.peerClosed {
		return net.ErrClosed
	}
	if st.s.err != nil {
		return st.s.err
	}
	if expired(st.wd) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (st *Stream) Write(p []byte) (int, error) {
	return st.write(p, false)
}

// WriteSetup sends target negotiation over the ordered control channel,
// independent of UDP congestion. It consumes normal stream and session credit.
func (st *Stream) WriteSetup(p []byte) (int, error) {
	return st.write(p, true)
}

func (st *Stream) write(p []byte, setup bool) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for len(p) > 0 {
		if err := st.writeErr(); err != nil {
			return total, err
		}
		if st.datagrams && !setup {
			return st.writeDatagrams(p), nil
		}
		remaining := min(window-int(st.sent-st.consumed), s.txLimit-int(s.stats.BufferBytes))
		if remaining <= 0 || len(st.ledger)-st.head >= maxFrames || len(s.queue) >= queueHighWater {
			s.stats.Backpressure++
			s.waiting[st] = true
			st.wait(st.writeWake, st.wd, &st.writeTimer)
			delete(s.waiting, st)
			continue
		}
		// OPEN and setup traffic can use the ordered channel immediately. Bulk
		// payload waits for the peer to have installed the stream before using UDP.
		if !setup && s.stats.UDPActive && !st.ready && len(p) > 256 {
			st.wait(st.writeWake, st.wd, &st.writeTimer)
			continue
		}
		useUDP := !setup && s.stats.UDPActive && st.ready
		if useUDP && s.flight >= s.cwnd {
			s.stats.Backpressure++
			s.waiting[st] = true
			st.wait(st.writeWake, st.wd, &st.writeTimer)
			delete(s.waiting, st)
			continue
		}
		n := min(len(p), remaining, 32<<10)
		if useUDP {
			n = min(n, maxPayload)
		}
		charge := retain(p[:n])
		if len(st.ledger) == cap(st.ledger) && st.head > 0 {
			live := copy(st.ledger, st.ledger[st.head:])
			clear(st.ledger[live:])
			st.ledger = st.ledger[:live]
			st.head = 0
		}
		st.ledger = append(st.ledger, charge)
		s.stats.BufferBytes += uint64(n)
		s.stats.BufferPeak = max(s.stats.BufferPeak, s.stats.BufferBytes)
		f := frame{op: data, charge: charge, id: st.id, off: st.sent, body: charge.body}
		if useUDP {
			select {
			case s.packets <- frame{op: data, id: f.id, off: f.off}:
				st.pending[f.off] = piece{f, time.Now()}
				s.flight++
				s.wakeMaintenance()
			default:
				s.enqueue(f)
			}
		} else {
			s.enqueue(f)
		}
		st.sent += uint64(n)
		total += n
		p = p[n:]
	}
	return total, nil
}

func (st *Stream) acknowledge(off uint64) {
	if _, ok := st.pending[off]; !ok {
		return
	}
	delete(st.pending, off)
	s := st.s
	s.flight--
	s.success++
	if s.success >= s.cwnd {
		s.cwnd = min(1024, s.cwnd+1)
		s.success = 0
	}
	s.wakeWriters()
}

// Session-wide limits also block TLS writers, independent of UDP flight.
func (s *Session) resumeAll() {
	for st := range s.waiting {
		signal(st.writeWake)
	}
	clear(s.waiting)
}

func (s *Session) wakeWriters() {
	if len(s.waiting) == 0 {
		return
	}
	slots := max(1, s.cwnd-s.flight)
	for st := range s.waiting {
		if st.sent-st.consumed >= window || len(st.ledger)-st.head >= maxFrames {
			continue
		}
		signal(st.writeWake)
		delete(s.waiting, st)
		slots--
		if slots <= 0 {
			break
		}
	}
}

func (st *Stream) releasePending() {
	s := st.s
	s.flight -= len(st.pending)
	clear(st.pending)
	s.wakeWriters()
}

func (st *Stream) CloseWrite() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if !st.writeClosed && !st.closed {
		st.writeClosed = true
		s.enqueue(frame{op: finish, id: st.id, off: st.sent})
		signal(st.writeWake)
	}
	return nil
}

func (st *Stream) Close() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if !st.closed {
		st.closed = true
		// Once the stream leaves the session table, no timer can repair it.
		// Commit outstanding bytes to TLS ahead of the terminal offset.
		for _, p := range st.pending {
			s.enqueue(p.f)
			s.stats.Retransmits++
		}
		st.releasePending()
		st.releaseCredit()
		st.clearDatagrams()
		for _, r := range st.in {
			if r != nil {
				r.recycle()
			}
		}
		if st.currentTCP != nil {
			st.currentTCP.recycle()
		}
		s.rxUsed -= st.rxUsed
		st.in = nil
		st.currentTCP = nil
		st.current = nil
		s.enqueue(frame{op: closeStream, id: st.id, off: st.sent})
		delete(s.streams, st.id)
		signal(st.readWake)
		signal(st.writeWake)
	}
	return nil
}

// SetDatagramMode switches subsequent writes to u16-length-delimited datagrams.
// Messages arriving before target negotiation finishes stay in a separate queue.
func (st *Stream) SetDatagramMode() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if st.closed {
		return net.ErrClosed
	}
	st.datagrams = true
	signal(st.readWake)
	return nil
}

func (st *Stream) releaseCredit() {
	for _, r := range st.ledger[st.head:] {
		st.s.release(r)
	}
	st.ledger = nil
	st.head = 0
	st.consumed = st.sent
}
