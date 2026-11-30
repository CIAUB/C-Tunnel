package l4

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	quic "github.com/nfltr/quic-go"
)

const (
	quicFlowHeaderSize = 8
	quicFlowQueue      = 32
	quicMaxPacket      = 1452
	quicUDPReady       = 1
)

type quicMux struct {
	control *quicControlConn
	flowsMu sync.RWMutex
	flows   map[uint64]*quicUDPFlow
	send    chan []byte
	fec     *quicFEC
}

func newQUICMux(control *quicControlConn) *quicMux {
	m := &quicMux{control: control, flows: make(map[uint64]*quicUDPFlow), send: make(chan []byte, quicFlowQueue)}
	if control.peer.ConnectionState().TLS.NegotiatedProtocol == quicFECALPN {
		m.fec = newQUICFEC()
	}
	go m.receive()
	go m.transmit()
	return m
}

func (m *quicMux) Close() error               { return m.control.Close() }
func (m *quicMux) CloseChan() <-chan struct{} { return m.control.peer.Context().Done() }

func (m *quicMux) OpenStream() (net.Conn, error) {
	s, err := m.control.peer.OpenStream()
	if err != nil {
		return nil, err
	}
	return &quicMuxStream{quicStreamConn: newQUICStreamConn(s, m.control.peer), mux: m}, nil
}

func (m *quicMux) AcceptStream() (net.Conn, error) {
	s, err := m.control.peer.AcceptStream(m.control.peer.Context())
	if err != nil {
		return nil, err
	}
	return &quicMuxStream{quicStreamConn: newQUICStreamConn(s, m.control.peer), mux: m}, nil
}

func (m *quicMux) receive() {
	for {
		frame, err := m.control.peer.ReceiveDatagram(m.control.peer.Context())
		if err != nil {
			return
		}
		if m.fec != nil {
			m.fec.receive(frame, m.deliver)
		} else {
			m.deliver(frame)
		}
	}
}

func (m *quicMux) deliver(frame []byte) {
	if len(frame) < quicFlowHeaderSize {
		return
	}
	m.flowsMu.RLock()
	flow := m.flows[binary.BigEndian.Uint64(frame)]
	m.flowsMu.RUnlock()
	if flow == nil {
		return
	}

	// Copy only the buffer that the application will read asynchronously.
	// FEC recovery can reuse and overwrite its scratch space immediately.
	payload := make([]byte, 2+len(frame)-quicFlowHeaderSize)
	binary.BigEndian.PutUint16(payload, uint16(len(payload)-2))
	copy(payload[2:], frame[quicFlowHeaderSize:])
	select {
	case flow.in <- payload:
	default:
		// A stalled UDP destination must not block other flows.
	}
}

func (m *quicMux) sendDatagram(frame []byte) bool {
	err := m.control.peer.SendDatagram(frame)
	var oversized *quic.DatagramTooLargeError
	if err != nil && !errors.As(err, &oversized) {
		_ = m.Close()
	}
	return err == nil
}

func (m *quicMux) transmit() {
	if m.fec != nil {
		m.fec.transmit(m.send, m.CloseChan(), m.sendDatagram)
		return
	}
	for {
		select {
		case frame := <-m.send:
			m.sendDatagram(frame)
		case <-m.CloseChan():
			return
		}
	}
}

type quicMuxStream struct {
	*quicStreamConn
	mux *quicMux
}

// quicDatagramFlow uses the authenticated per-flow stream only for opening and
// closing the association. Application packets use unreliable QUIC DATAGRAMs.
func quicDatagramFlow(conn net.Conn, requester bool) (net.Conn, error) {
	stream, ok := conn.(*quicMuxStream)
	if !ok {
		return conn, nil
	}
	m := stream.mux
	id := uint64(stream.StreamID())
	f := &quicUDPFlow{
		quicMuxStream: stream, id: id, in: make(chan []byte, quicFlowQueue),
		closed: make(chan struct{}), deadlineChange: make(chan struct{}),
	}

	m.flowsMu.Lock()
	m.flows[id] = f
	m.flowsMu.Unlock()

	// Register the flow before its peer is allowed to send the first datagram.
	_ = stream.SetDeadline(time.Now().Add(handshakeTimeout))
	var ready = [1]byte{quicUDPReady}
	var err error
	if requester {
		_, err = io.ReadFull(stream, ready[:])
		if err == nil && ready[0] != quicUDPReady {
			err = errors.New("invalid QUIC UDP readiness signal")
		}
	} else {
		_, err = stream.Write(ready[:])
	}
	_ = stream.SetDeadline(time.Time{})
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	go func() {
		// UDP data never appears on this stream after the readiness signal.
		var b [1]byte
		_, _ = stream.Read(b[:])
		_ = f.Close()
	}()
	return f, nil
}

type quicUDPFlow struct {
	*quicMuxStream
	id     uint64
	in     chan []byte
	closed chan struct{}
	once   sync.Once

	readMu         sync.Mutex
	pending        []byte
	deadlineMu     sync.Mutex
	readDeadline   time.Time
	writeDeadline  time.Time
	deadlineChange chan struct{}
}

func (f *quicUDPFlow) Close() error {
	f.once.Do(func() {
		close(f.closed)
		f.mux.flowsMu.Lock()
		delete(f.mux.flows, f.id)
		f.mux.flowsMu.Unlock()
		_ = f.quicMuxStream.Close()
	})
	return nil
}

func (f *quicUDPFlow) SetDeadline(t time.Time) error {
	f.SetReadDeadline(t)
	return f.SetWriteDeadline(t)
}

func (f *quicUDPFlow) SetReadDeadline(t time.Time) error {
	f.deadlineMu.Lock()
	f.readDeadline = t
	close(f.deadlineChange)
	f.deadlineChange = make(chan struct{})
	f.deadlineMu.Unlock()
	return nil
}

func (f *quicUDPFlow) SetWriteDeadline(t time.Time) error {
	f.deadlineMu.Lock()
	f.writeDeadline = t
	f.deadlineMu.Unlock()
	return nil
}

func (f *quicUDPFlow) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	f.readMu.Lock()
	defer f.readMu.Unlock()
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
	}
	for len(f.pending) == 0 {
		frame, err := f.next()
		if err != nil {
			return 0, err
		}
		f.pending = frame
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

func (f *quicUDPFlow) next() ([]byte, error) {
	for {
		f.deadlineMu.Lock()
		deadline, change := f.readDeadline, f.deadlineChange
		f.deadlineMu.Unlock()
		if deadline.IsZero() {
			select {
			case frame := <-f.in:
				return frame, nil
			case <-f.closed:
				return nil, net.ErrClosed
			case <-change:
				continue
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(left)
		select {
		case frame := <-f.in:
			timer.Stop()
			return frame, nil
		case <-f.closed:
			timer.Stop()
			return nil, net.ErrClosed
		case <-timer.C:
			return nil, os.ErrDeadlineExceeded
		case <-change:
			timer.Stop()
		}
	}
}

func (f *quicUDPFlow) Write(p []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
	}
	f.deadlineMu.Lock()
	deadline := f.writeDeadline
	f.deadlineMu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	maxPayload := quicMaxPacket - quicFlowHeaderSize
	if f.mux.fec != nil {
		maxPayload = quicFECMaxPayload
	}
	sent := 0
	for len(p) != 0 {
		if len(p) < 2 {
			return sent, io.ErrUnexpectedEOF
		}
		n := int(binary.BigEndian.Uint16(p))
		if len(p) < 2+n {
			return sent, io.ErrUnexpectedEOF
		}
		if n <= maxPayload {
			frame := make([]byte, quicFlowHeaderSize+n)
			binary.BigEndian.PutUint64(frame, f.id)
			copy(frame[quicFlowHeaderSize:], p[2:2+n])
			select {
			case f.mux.send <- frame:
			default:
				// Keep the aging queue bounded during congestion. Application
				// datagrams are deliberately lossy and are never retried.
			}
		}
		sent += 2 + n
		p = p[2+n:]
	}
	return sent, nil
}
