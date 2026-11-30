package l4

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"syscall"
)

const (
	quicPacketOverhead = 12 + 16 // AES-GCM nonce and tag
	quicOuterPacketMax = quicInitialPacket + quicPacketOverhead
)

// Keep the socket options used to set DF, while exposing only ReadFrom and
// WriteTo so QUIC cannot bypass the authenticated packet wrapper via OOB I/O.
type quicPacketSocket interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type quicPacketConn struct {
	quicPacketSocket
	tx, rx cipher.AEAD

	txMu  sync.Mutex
	txBuf [quicOuterPacketMax]byte
	rxMu  sync.Mutex
	rxBuf [quicOuterPacketMax + 1]byte // Detect an oversized UDP message.
}

func newQUICPacketConn(udp quicPacketSocket, token string, dialer bool) (*quicPacketConn, error) {
	toListener, err := quicPacketAEAD(token, "ctunnel/quic-packet/v1/to-listener")
	if err != nil {
		return nil, err
	}
	toDialer, err := quicPacketAEAD(token, "ctunnel/quic-packet/v1/to-dialer")
	if err != nil {
		return nil, err
	}
	if dialer {
		return &quicPacketConn{quicPacketSocket: udp, tx: toListener, rx: toDialer}, nil
	}
	return &quicPacketConn{quicPacketSocket: udp, tx: toDialer, rx: toListener}, nil
}

func quicPacketAEAD(token, label string) (cipher.AEAD, error) {
	key := hmac.New(sha256.New, []byte(token))
	key.Write([]byte(label))
	block, err := aes.NewCipher(key.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (c *quicPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > quicInitialPacket {
		return 0, syscall.EMSGSIZE
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	sealed := c.tx.Seal(c.txBuf[:0], nil, p, nil)
	n, err := c.quicPacketSocket.WriteTo(sealed, addr)
	if err != nil {
		return 0, err
	}
	if n != len(sealed) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *quicPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	for {
		n, addr, err := c.quicPacketSocket.ReadFrom(c.rxBuf[:])
		if err != nil {
			return 0, nil, err
		}
		if n <= quicPacketOverhead || n > quicOuterPacketMax || n-quicPacketOverhead > len(p) {
			continue
		}
		plain, err := c.rx.Open(p[:0], nil, c.rxBuf[:n], nil)
		if err == nil {
			return len(plain), addr, nil
		}
	}
}
