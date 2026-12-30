// Package atlas multiplexes reliable byte streams and expiring datagrams over
// a UDP path backed by a persistent, mutually authenticated TLS connection.
package atlas

import (
	"bufio"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	openStream byte = iota + 1
	opened
	data
	received
	credit
	finish
	closeStream
	datagram
	ping
	pong
)

const (
	// V1 peers ignore the offset on OPEN and reply with zero. Only send
	// cumulative credits when both endpoints advertised this capability.
	cumulativeCredit = 1
	headerSize       = 17
	maxFrame         = 65535 + 2
	maxStreams       = 1024
	window           = 64 << 10
	maxFrames        = 128
	datagramTTL      = 250 * time.Millisecond
	tcpLimit         = 32 << 20
	udpLimit         = 8 << 20
	udpStreamLimit   = 256 << 10
	// Pause admission and new payloads when the TLS writer stalls. Leave
	// headroom for receipts and credits for every already-admitted frame,
	// plus lifecycle messages and path repairs.
	queueHighWater   = 4096
	maxControlFrames = queueHighWater + 2*maxStreams*maxFrames + 8*maxStreams
)

var errProtocol = errors.New("atlas: invalid frame")

type frame struct {
	op      byte
	id      uint32
	off     uint64
	body    []byte
	expires time.Time
	charge  *reservation
	packet  *outgoing
}

func (f frame) appendTo(b []byte) []byte {
	b = append(b, f.op)
	b = binary.BigEndian.AppendUint32(b, f.id)
	b = binary.BigEndian.AppendUint64(b, f.off)
	b = binary.BigEndian.AppendUint32(b, uint32(len(f.body)))
	return append(b, f.body...)
}

func decode(h []byte) (frame, int, error) {
	if len(h) < headerSize {
		return frame{}, 0, errProtocol
	}
	f := frame{op: h[0], id: binary.BigEndian.Uint32(h[1:]), off: binary.BigEndian.Uint64(h[5:])}
	n := binary.BigEndian.Uint32(h[13:])
	if n > maxFrame || (f.id == 0) != (f.op == ping || f.op == pong) {
		return frame{}, 0, errProtocol
	}
	switch f.op {
	case data:
		if n == 0 || n > window {
			return frame{}, 0, errProtocol
		}
	case datagram:
		if n < 2 {
			return frame{}, 0, errProtocol
		}
	case openStream, opened, credit, received, finish, closeStream, ping, pong:
		if n != 0 {
			return frame{}, 0, errProtocol
		}
	default:
		return frame{}, 0, errProtocol
	}
	return f, int(n), nil
}

// Snapshot contains per-session counts. Switches includes initial UDP activation.
type Snapshot struct {
	// BufferBytes counts retained TCP payload, including queued repairs. UDP
	// has a separate budget shared by the send and receive queues.
	BufferBytes, BufferLimit, BufferPeak, Backpressure, UDPQueuedBytes uint64
	UDPActive                                                          bool
	Switches, Retransmits, Expired, Dropped, UnackedBytes              uint64
	UDPBytes, TCPBytes                                                 uint64
}

// Session owns the two sockets. The reliable channel carries stream lifecycle,
// receipt confirmations, byte credits and repairs independently of UDP health.
type Session struct {
	conn            net.Conn
	udp             *net.UDPConn
	seal, open      cipher.AEAD
	done, closed    chan struct{}
	accept          chan *Stream
	wake            chan struct{}
	packets         chan frame
	probes          chan frame
	maintenanceWake chan struct{}

	// mu protects all stream and path state. Never perform socket I/O while held.
	mu                        sync.Mutex
	err                       error
	stats                     Snapshot
	streams                   map[uint32]*Stream
	waiting                   map[*Stream]bool
	next, remote              uint32
	queue                     []frame
	txLimit, udpLimit, rxUsed int
	enabled                   bool
	maintenanceIdle           bool
	peer                      netip.AddrPort
	peerIP                    netip.Addr
	since, lastPong           time.Time
	rtt                       time.Duration
	lastEcho                  uint64
	replies                   int
	unanswered                int
	flight                    int
	cwnd                      int
	success                   int
	lastLoss                  time.Time
}

// New takes ownership on success. conn must already be an authenticated TLS
// connection and key must be a fresh, session-specific 32-byte TLS exporter.
// The listener binds UDP on its TCP port. Both UDP sockets are unconnected.
func New(conn net.Conn, dialer bool, udp *net.UDPConn, key []byte) (*Session, error) {
	if conn == nil || conn.RemoteAddr() == nil || udp == nil || udp.RemoteAddr() != nil || len(key) != 32 {
		return nil, errors.New("atlas: invalid sockets or exporter")
	}
	remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil || remote.Port() == 0 {
		return nil, errors.New("atlas: invalid peer endpoint")
	}
	send, recv := trafficKeys(key)
	s := &Session{
		conn: conn, udp: udp, seal: send, open: recv,
		txLimit: tcpLimit, udpLimit: udpLimit,
		done: make(chan struct{}), closed: make(chan struct{}), accept: make(chan *Stream, maxStreams),
		wake: make(chan struct{}, 1), packets: make(chan frame, 2048), probes: make(chan frame, 16), maintenanceWake: make(chan struct{}, 1),
		streams: make(map[uint32]*Stream), waiting: make(map[*Stream]bool),
		next: 2, remote: 1, enabled: true, since: time.Now(),
		peerIP: remote.Addr().Unmap(), cwnd: initialFlight,
	}
	if dialer {
		s.next, s.remote = 1, 2
		s.seal, s.open = recv, send
		s.peer = netip.AddrPortFrom(s.peerIP, remote.Port())
	}
	_ = udp.SetReadBuffer(4 << 20)
	_ = udp.SetWriteBuffer(4 << 20)
	go s.readTLS()
	go s.writeTLS()
	go s.readUDP()
	go s.writeUDP()
	go s.maintain()
	return s, nil
}

func (s *Session) Stats() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := s.stats
	result.BufferLimit = uint64(s.txLimit)
	for _, st := range s.streams {
		result.UnackedBytes += st.sent - st.consumed
	}
	return result
}

func (s *Session) CloseChan() <-chan struct{} { return s.done }
func (s *Session) Close() error {
	s.fail(net.ErrClosed)
	<-s.closed
	return nil
}

func (s *Session) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failLocked(err)
}

func (s *Session) failLocked(err error) {
	if s.err != nil {
		return
	}
	for _, st := range s.streams {
		st.clearDatagrams()
		for _, r := range st.in {
			if r != nil {
				r.recycle()
			}
		}
		if st.currentTCP != nil {
			st.currentTCP.recycle()
		}
		st.in = nil
		st.current = nil
		st.currentTCP = nil
		st.pending = nil
		st.ledger = nil
		st.head = 0
		st.out = nil
		st.rxUsed = 0
	}
	for i := range s.queue {
		if s.queue[i].packet != nil {
			if b := s.queue[i].packet.consume(); b != nil {
				b.recycle()
			}
		}
	}
	for len(s.packets) > 0 {
		select {
		case f := <-s.packets:
			if f.packet != nil {
				if b := f.packet.consume(); b != nil {
					b.recycle()
				}
			}
		default:
			goto drainedPackets
		}
	}
drainedPackets:
	for len(s.probes) > 0 {
		select {
		case <-s.probes:
		default:
			goto drainedProbes
		}
	}
drainedProbes:
	s.stats.UDPActive = false
	s.stats.BufferBytes = 0
	s.stats.UDPQueuedBytes = 0
	s.err = err
	close(s.done)
	s.queue = nil
	s.streams = nil
	s.waiting = nil
	s.rxUsed = 0
	for len(s.accept) > 0 {
		select {
		case <-s.accept:
		default:
			return
		}
	}
}

func (s *Session) OpenStream() (net.Conn, error) {
	// Preallocate stream state outside the session mutex so concurrent opens do
	// not serialize map and channel allocations behind reads and writes.
	st := newStream(s, 0)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if len(s.queue) >= queueHighWater {
		s.stats.Backpressure++
		return nil, errors.New("atlas: control channel busy")
	}
	if len(s.streams) >= maxStreams || s.next >= ^uint32(0)-1 {
		return nil, errors.New("atlas: stream limit")
	}
	st.id = s.next
	s.next += 2
	s.streams[st.id] = st
	s.enqueue(frame{op: openStream, id: st.id, off: cumulativeCredit})
	if s.err != nil {
		return nil, s.err
	}
	return st, nil
}

func (s *Session) AcceptStream() (net.Conn, error) {
	select {
	case <-s.done:
		return nil, net.ErrClosed
	case st := <-s.accept:
		select {
		case <-s.done:
			return nil, net.ErrClosed
		default:
			return st, nil
		}
	}
}

func newStream(s *Session, id uint32) *Stream {
	return &Stream{
		s: s, id: id, readWake: make(chan struct{}, 1), writeWake: make(chan struct{}, 1),
		in: make(map[uint64]*reservation), pending: make(map[uint64]piece), out: make(map[*outgoing]struct{}),
	}
}

func (s *Session) addStream(id uint32) *Stream {
	st := newStream(s, id)
	s.streams[id] = st
	return st
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// TCP queue is bounded independently of per-stream credit. Control traffic
// never waits behind a flow whose application stopped reading.
func (s *Session) enqueue(f frame) {
	if s.err != nil {
		return
	}
	if len(s.queue) >= maxControlFrames {
		s.failLocked(errors.New("atlas: reliable queue exhausted"))
		return
	}
	wasEmpty := len(s.queue) == 0
	s.queue = append(s.queue, f)
	if f.charge != nil {
		f.charge.refs++
	}
	if wasEmpty {
		signal(s.wake)
	}
}

func (s *Session) writeTLS() {
	out := make([]byte, 0, 96<<10)
	for {
		select {
		case <-s.done:
			return
		case <-s.wake:
		}
		for {
			s.mu.Lock()
			out = out[:0]
			throttled := len(s.queue) >= queueHighWater
			i := 0
			for i < len(s.queue) && len(out) < 64<<10 {
				f := s.queue[i]
				s.queue[i] = frame{}
				i++
				if f.op == received {
					// A queued credit already covers this receipt. Leave
					// selective acknowledgements for holes and slow readers.
					if st := s.streams[f.id]; st != nil && st.cumulative && f.off < st.read {
						continue
					}
				}
				if f.packet != nil {
					m := f.packet.consume()
					if m == nil {
						continue
					}
					f.body = m.body
					out = f.appendTo(out)
					s.stats.TCPBytes += uint64(len(f.body))
					m.recycle()
					continue
				}
				out = f.appendTo(out)
				if f.charge != nil {
					s.release(f.charge)
				}
				s.stats.TCPBytes += uint64(len(f.body))
			}
			if i == len(s.queue) {
				if cap(s.queue) > queueHighWater {
					s.queue = nil
				} else {
					s.queue = s.queue[:0]
				}
			} else if i >= cap(s.queue)/2 {
				n := copy(s.queue, s.queue[i:])
				clear(s.queue[n:])
				if cap(s.queue) > queueHighWater && n <= queueHighWater/2 {
					shrunk := make([]frame, n, queueHighWater)
					copy(shrunk, s.queue[:n])
					s.queue = shrunk
				} else {
					s.queue = s.queue[:n]
				}
			} else {
				s.queue = s.queue[i:]
			}
			if throttled && len(s.queue) < queueHighWater {
				s.resumeAll()
			}

			s.mu.Unlock()
			if len(out) == 0 {
				break
			}
			n, err := s.conn.Write(out)
			if err != nil || n != len(out) {
				if err == nil {
					err = io.ErrShortWrite
				}
				s.fail(err)
				return
			}
		}
	}
}

func (s *Session) readTLS() {
	r := bufio.NewReaderSize(s.conn, 64<<10)
	var h [headerSize]byte

	for {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			s.fail(err)
			return
		}
		f, n, err := decode(h[:])
		if err != nil || f.op == ping || f.op == pong {
			s.fail(errProtocol)
			return
		}
		if n > 0 {
			// Read directly into storage that can be handed to the stream.
			f.charge = borrow(n)
			f.body = f.charge.body
			if _, err := io.ReadFull(r, f.body); err != nil {
				f.charge.recycle()
				s.fail(err)
				return
			}
		}
		s.mu.Lock()
		if s.err == nil {
			s.handle(f, false)
			// Process already buffered receipts and credits under one lock.
			// Never call into the socket while holding it.
			for i := 1; i < 64 && s.err == nil && r.Buffered() >= headerSize; i++ {
				header, _ := r.Peek(headerSize)
				if header[0] != received && header[0] != credit {
					break
				}
				next, _, err := decode(header)
				if err != nil {
					s.failLocked(err)
					break
				}
				_, _ = r.Discard(headerSize)
				s.handle(next, false)
			}
		} else if f.charge != nil {
			f.charge.recycle()
		}
		stopped := s.err != nil
		s.mu.Unlock()
		if stopped {
			return
		}
	}
}

func (s *Session) handle(f frame, fromUDP bool) {
	if f.op == openStream {
		if f.id != s.remote || len(s.streams) >= maxStreams {
			s.failLocked(errProtocol)
			return
		}
		s.remote += 2
		st := s.addStream(f.id)
		st.ready = true
		var features uint64
		if f.off == cumulativeCredit {
			st.cumulative = true
			features = cumulativeCredit
		}
		s.enqueue(frame{op: opened, id: f.id, off: features})
		select {
		case s.accept <- st:
		default:
			s.failLocked(errors.New("atlas: accept queue full"))
		}
		return
	}
	st := s.streams[f.id]
	if st == nil {
		if f.charge != nil {
			f.charge.recycle()
		}
		return
	} // late packet or acknowledgement after local Close
	switch f.op {
	case opened:
		st.cumulative = f.off == cumulativeCredit
		st.ready = true
		signal(st.writeWake)
	case data:
		st.receive(f)
		if fromUDP {
			s.enqueue(frame{op: received, id: f.id, off: f.off})
		}
	case datagram:
		st.receiveDatagram(f)
	case received:
		st.acknowledge(f.off)
	case credit:
		if st.peerClosed {
			return
		}
		if f.off <= st.consumed || f.off > st.sent {
			s.failLocked(errProtocol)
			return
		}
		for st.consumed < f.off {
			if st.head == len(st.ledger) {
				s.failLocked(errProtocol)
				return
			}
			r := st.ledger[st.head]
			end := st.consumed + uint64(len(r.body))
			if end > f.off || (!st.cumulative && end != f.off) {
				s.failLocked(errProtocol)
				return
			}
			// A consumed range also confirms delivery.
			if len(st.pending) > 0 {
				st.acknowledge(st.consumed)
			}
			st.consumed = end
			s.release(r)
			st.ledger[st.head] = nil
			st.head++
		}
		if st.head == len(st.ledger) {
			st.head = 0
			st.ledger = st.ledger[:0]
		}
		signal(st.writeWake)
	case finish, closeStream:
		if f.off < st.read || f.off-st.read > window || st.fin && f.off != st.end {
			s.failLocked(errProtocol)
			return
		}
		st.fin, st.end = true, f.off
		if f.op == closeStream {
			st.peerClosed = true
			st.releasePending()
			st.releaseCredit()
			signal(st.writeWake)
		}
		signal(st.readWake)
	}
}
