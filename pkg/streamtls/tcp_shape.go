package streamtls

import (
	"math/rand/v2"
	"net"
)

const (
	tcpHandshakeShapeBytes = 4 << 10
	tcpRecordShapeBytes    = 8 << 10
	tcpChunkMin            = 320
	tcpChunkMax            = 1240
)

// tcpChunkSize varies early write boundaries without adding data or timers.
// It bounds one write, not a TCP segment: the kernel may coalesce writes.
func tcpChunkSize(available, intensity int) int {
	lower := tcpChunkMin - intensity/2
	if available <= lower {
		return available
	}
	return min(available, lower+rand.IntN(tcpChunkMax-lower+1))
}

// tcpHandshakeWriter splits a small prefix of the underlying TLS writes. The
// TLS library still creates and verifies the original handshake records.
type tcpHandshakeWriter struct {
	fullWriteConn
	remaining int
	intensity int
}

func newTCPHandshakeWriter(raw net.Conn, intensity int) *tcpHandshakeWriter {
	writer := &tcpHandshakeWriter{
		fullWriteConn: fullWriteConn{Conn: raw},
		intensity:     intensity,
	}
	if intensity > 0 {
		writer.remaining = tcpHandshakeShapeBytes
	}
	return writer
}

func (w *tcpHandshakeWriter) Write(p []byte) (int, error) {
	written := 0
	for w.remaining > 0 && len(p) > 0 {
		size := tcpChunkSize(min(len(p), w.remaining), w.intensity)
		n, err := w.fullWriteConn.Write(p[:size])
		written += n
		w.remaining -= n
		if err != nil {
			return written, err
		}
		p = p[size:]
	}
	n, err := w.fullWriteConn.Write(p)
	return written + n, err
}
