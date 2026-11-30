package streamtls

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"

	"golang.org/x/crypto/chacha20poly1305"
)

const wsMaxPlaintext = 16 << 10

// webSocketRecords adds independently sequenced authenticated records to a
// byte stream. Its caller serializes reads and writes in each direction.
type webSocketRecords struct {
	net.Conn
	send, recv cipher.AEAD
	sendSeq    uint64
	recvSeq    uint64

	header  [2]byte
	headerN int
	body    []byte
	bodyN   int
	pending []byte
	readErr error

	out      []byte
	writeErr error
}

func (c *webSocketRecords) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	if len(c.pending) == 0 {
		if err := c.receive(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *webSocketRecords) receive() error {
	if c.recvSeq == math.MaxUint64 {
		return c.failRead(errors.New("WebSocket receive sequence exhausted"))
	}
	n, err := io.ReadFull(c.Conn, c.header[c.headerN:])
	c.headerN += n
	if err != nil {
		return c.failRead(err)
	}
	size := int(binary.BigEndian.Uint16(c.header[:]) ^ webSocketRecordLengthMask(c.recv, c.recvSeq))
	if size <= c.recv.Overhead() || size > wsMaxPlaintext+c.recv.Overhead() {
		return c.failRead(errors.New("invalid WebSocket encrypted record length"))
	}
	if cap(c.body) < size {
		c.body = make([]byte, size)
	}
	c.body = c.body[:size]
	n, err = io.ReadFull(c.Conn, c.body[c.bodyN:])
	c.bodyN += n
	if err != nil {
		return c.failRead(err)
	}
	nonce := webSocketRecordNonce(c.recvSeq)
	pending, err := c.recv.Open(c.body[:0], nonce[:], c.body, c.header[:])
	if err != nil {
		return c.failRead(err)
	}
	c.recvSeq++
	c.pending = pending
	c.headerN = 0
	c.bodyN = 0
	return nil
}

func (c *webSocketRecords) failRead(err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		c.readErr = err
	}
	return err
}

func (c *webSocketRecords) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > wsMaxPlaintext || c.sendSeq == math.MaxUint64 {
		c.writeErr = errors.New("invalid WebSocket encrypted record length or sequence")
		return 0, c.writeErr
	}
	size := len(p) + c.send.Overhead()
	if cap(c.out) < len(c.header)+size {
		c.out = make([]byte, len(c.header), len(c.header)+size)
	}
	header := c.out[:len(c.header)]
	binary.BigEndian.PutUint16(header, uint16(size)^webSocketRecordLengthMask(c.send, c.sendSeq))
	nonce := webSocketRecordNonce(c.sendSeq)
	wire := c.send.Seal(header, nonce[:], p, header)
	if n, err := c.Conn.Write(wire); err != nil {
		c.writeErr = err
	} else if n != len(wire) {
		c.writeErr = io.ErrShortWrite
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.sendSeq++
	return len(p), nil
}

func webSocketRecordNonce(sequence uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], sequence)
	return nonce
}

// The mask uses a separate nonce domain from record encryption. The masked
// header is also authenticated as additional data by the record tag.
func webSocketRecordLengthMask(aead cipher.AEAD, sequence uint64) uint16 {
	nonce := webSocketRecordNonce(sequence)
	nonce[0] = 1
	var tag [chacha20poly1305.Overhead]byte
	return binary.BigEndian.Uint16(aead.Seal(tag[:0], nonce[:], nil, nil))
}
