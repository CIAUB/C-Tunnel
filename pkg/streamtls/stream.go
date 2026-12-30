package streamtls

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

const (
	// MaxPadding bounds optional WebSocket padding or TCP shaping intensity.
	MaxPadding = 256
	// MaxJitter bounds the configurable delay before the authenticated handshake.
	MaxJitter = 25 * time.Millisecond

	handshakeTimeout = 10 * time.Second
	headerSize       = 4
	maxPayload       = 16*1024 - headerSize - MaxPadding
	maxFrameBufSize  = 16 * 1024
)

var frameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxFrameBufSize)
		return &b
	},
}

// Options controls WebSocket padding or TCP shaping intensity and optional jitter.
type Options struct {
	Padding int
	Jitter  time.Duration
}

// Validate checks the limits shared by config parsing and the stream.
func (o Options) Validate() error {
	if o.Padding < 0 || o.Padding > MaxPadding {
		return fmt.Errorf("transport padding must be between 0 and %d bytes", MaxPadding)
	}
	if o.Jitter < 0 || o.Jitter > MaxJitter {
		return fmt.Errorf("transport jitter must be between 0 and %s", MaxJitter)
	}
	return nil
}

// Wrap completes the TLS 1.3 handshake before returning a framed connection.
// The returned connection supports CloseWrite and UnderlyingConn.
func Wrap(ctx context.Context, raw net.Conn, config *tls.Config, server bool, opts Options) (net.Conn, error) {
	if err := opts.Validate(); err != nil {
		raw.Close()
		return nil, err
	}
	if config == nil {
		raw.Close()
		return nil, errors.New("transport TLS configuration is required")
	}
	if !server && config.InsecureSkipVerify && config.VerifyConnection == nil {
		raw.Close()
		return nil, errors.New("transport TLS client requires server authentication")
	}

	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if opts.Jitter > 0 {
		delay := rand.N(opts.Jitter + 1)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			raw.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	var conn *tls.Conn
	wire := newTCPHandshakeWriter(raw, opts.Padding)
	if server {
		conn = tls.Server(wire, config)
	} else {
		conn = tls.Client(wire, config)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("transport TLS handshake: %w", err)
	}
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.DidResume {
		raw.Close()
		return nil, errors.New("transport requires a full TLS 1.3 handshake")
	}
	wire.remaining = 0
	framed := &stream{Conn: conn, raw: raw}
	if opts.Padding > 0 {
		framed.shapeRemaining = tcpRecordShapeBytes
		framed.shapeIntensity = opts.Padding
	}
	return framed, nil
}

// Frame adds the framed half-close protocol to a logical stream that already
// runs inside an authenticated and encrypted transport.
func Frame(conn net.Conn) net.Conn {
	return &stream{Conn: conn, raw: conn}
}

// crypto/tls expects each successful Write to consume the whole record.
type fullWriteConn struct {
	net.Conn
}

func (c fullWriteConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n, err := c.Conn.Write(p)
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
		p = p[n:]
	}
	return written, nil
}

type stream struct {
	net.Conn
	raw            net.Conn
	padding        int
	shapeRemaining int
	shapeIntensity int

	readMu  sync.Mutex
	readErr error
	header  [headerSize]byte
	headerN int
	bodyPtr *[]byte
	body    []byte
	bodyN   int
	pending []byte

	writeMu     sync.Mutex
	writeErr    error
	writeClosed bool
}

func (c *stream) releaseBody() {
	if c.bodyPtr != nil {
		frameBufPool.Put(c.bodyPtr)
		c.bodyPtr = nil
	}
	c.body = nil
	c.pending = nil
}

// makeFrameBuffer reserves a power-of-two capacity to
// accommodate varying payload and padding lengths up to 16 KiB.
func makeFrameBuffer(size int) []byte {
	return make([]byte, 1<<bits.Len(uint(size-1)))
}

func (c *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readErr != nil {
		return 0, c.readErr
	}
	if len(c.pending) == 0 {
		if err := c.readRecord(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	if len(c.pending) == 0 && c.bodyN == 0 {
		c.releaseBody()
	}
	return n, nil
}

// Each TLS read may contain part of a frame or span frame boundaries.
func (c *stream) readRecord() error {
	n, err := io.ReadFull(c.Conn, c.header[c.headerN:])
	c.headerN += n
	if err != nil {
		return c.recordReadError(err)
	}
	payload := int(binary.BigEndian.Uint16(c.header[:2]))
	padding := int(binary.BigEndian.Uint16(c.header[2:]))
	switch {
	case payload == 0 && padding == 0:
		return c.finishRead(io.EOF)
	case payload == 0 || payload > maxPayload || padding > MaxPadding:
		return c.finishRead(errors.New("invalid transport frame size"))
	}

	size := payload + padding
	// A timed-out frame keeps its header, so resuming it reuses the same buffer.
	if c.body == nil || size > len(c.body) {
		c.pending = nil
		if c.bodyPtr == nil {
			bp := frameBufPool.Get().(*[]byte)
			c.bodyPtr = bp
			c.body = *bp
		}
		if size > len(c.body) {
			c.releaseBody()
			c.body = makeFrameBuffer(size)
		}
	}
	n, err = io.ReadFull(c.Conn, c.body[c.bodyN:size])
	c.bodyN += n
	if err != nil {
		return c.recordReadError(err)
	}
	c.pending = c.body[:payload]
	c.headerN = 0
	c.bodyN = 0
	return nil
}

func (c *stream) recordReadError(err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	var networkError net.Error
	if !errors.As(err, &networkError) || !networkError.Timeout() {
		return c.finishRead(err)
	}
	return err
}

func (c *stream) finishRead(err error) error {
	c.readErr = err
	c.releaseBody()
	return err
}

func (c *stream) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	written := 0
	for len(p) > 0 {
		size := min(len(p), maxPayload)
		if c.shapeRemaining > 0 {
			size = tcpChunkSize(min(size, c.shapeRemaining), c.shapeIntensity)
		}
		padding := 0
		if c.padding > 0 {
			padding = rand.IntN(c.padding + 1)
		}
		if err := c.writeRecord(p[:size], padding); err != nil {
			return written, err
		}
		written += size
		c.shapeRemaining = max(c.shapeRemaining-size, 0)
		p = p[size:]
	}
	return written, nil
}

func (c *stream) writeRecord(payload []byte, padding int) error {
	payloadEnd := headerSize + len(payload)
	end := payloadEnd + padding
	var frame []byte
	if end <= maxFrameBufSize {
		bp := frameBufPool.Get().(*[]byte)
		defer frameBufPool.Put(bp)
		frame = (*bp)[:end]
	} else {
		frame = makeFrameBuffer(end)[:end]
	}
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	binary.BigEndian.PutUint16(frame[2:headerSize], uint16(padding))
	copy(frame[headerSize:payloadEnd], payload)
	clear(frame[payloadEnd:])
	n, err := c.Conn.Write(frame)
	if err == nil && n != end {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.writeErr = err
	}
	return err
}

// CloseWrite sends an authenticated FIN while leaving the read side open.
func (c *stream) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil || c.writeClosed {
		return c.writeErr
	}
	if err := c.writeRecord(nil, 0); err != nil {
		return err
	}
	c.writeClosed = true
	return nil
}

// Close terminates the underlying connection and unblocks both directions.
func (c *stream) Close() error {
	err := c.UnderlyingConn().Close()
	if c.readMu.TryLock() {
		if len(c.pending) == 0 && c.bodyN == 0 {
			c.releaseBody()
		}
		c.readMu.Unlock()
	}
	return err
}

// UnderlyingConn returns the transport connection for caller-side tuning.
func (c *stream) UnderlyingConn() net.Conn {
	return c.raw
}

// ExportKeyingMaterial derives application keying material from an authenticated
// session. Labels and context separate callers and their protocols.
func ExportKeyingMaterial(conn net.Conn, label string, context []byte, length int) ([]byte, error) {
	switch c := conn.(type) {
	case interface {
		ExportKeyingMaterial(string, []byte, int) ([]byte, error)
	}:
		return c.ExportKeyingMaterial(label, context, length)
	case *stream:
		return ExportKeyingMaterial(c.Conn, label, context, length)
	case *tls.Conn:
		state := c.ConnectionState()
		return state.ExportKeyingMaterial(label, context, length)
	default:
		return nil, errors.New("authenticated transport connection is required")
	}
}
