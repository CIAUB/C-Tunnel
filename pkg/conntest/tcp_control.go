package conntest

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"time"

	"ctunnel/pkg/speedtest"
	"ctunnel/pkg/streamtls"
)

// StartTCP shares the speed server's listener and connection cap. A blocked
// control datagram must not be interpreted as a failed transport probe.
func (r *Responder) StartTCP(addr string) (string, func(), error) {
	cfg, err := streamtls.ServerConfig(r.identity)
	if err != nil {
		return "", nil, err
	}
	return speedtest.StartWithControl(addr, func(raw net.Conn) {
		conn := tls.Server(raw, cfg)
		if conn.HandshakeContext(r.ctx) != nil {
			return
		}
		var token [tokenLen]byte
		if _, err := io.ReadFull(conn, token[:]); err != nil || subtle.ConstantTimeCompare(token[:], r.token) != 1 {
			return
		}
		if _, err := conn.Write([]byte{1}); err != nil {
			return
		}
		var header [8]byte
		var payload [64]byte
		for r.ctx.Err() == nil {
			conn.SetDeadline(time.Now().Add(2 * time.Minute))
			if _, err := io.ReadFull(conn, header[:]); err != nil {
				return
			}
			if header[0] == ctlReport {
				// The same nonce may already have arrived over UDP with a lost ACK.
				data := make([]byte, binary.BigEndian.Uint16(header[2:4]))
				if _, err := io.ReadFull(conn, data); err != nil {
					return
				}
				nonce := binary.BigEndian.Uint32(header[4:])
				r.mu.Lock()
				fresh := !r.nonces[nonce] && len(r.nonces) < 4096
				if fresh {
					r.nonces[nonce] = true
					delete(r.chunks, nonce)
				}
				r.mu.Unlock()
				if fresh {
					r.deliverReport(data, raw.RemoteAddr().(*net.TCPAddr).IP.String())
				}
				return
			}
			if header[0] == ctlL4Diag {
				data := r.controlL4Diag()
				var lenHdr [2]byte
				binary.BigEndian.PutUint16(lenHdr[:], uint16(len(data)))
				if _, err := conn.Write(lenHdr[:]); err != nil {
					return
				}
				if _, err := conn.Write(data); err != nil {
					return
				}
				continue
			}
			size := int(header[1])
			if size > len(payload) {
				return
			}
			switch header[0] {
			case ctlL4Start, ctlL4Read, ctlL4ReadV2, ctlL4Stop, ctlL4Measure:
			default:
				return
			}
			if _, err := io.ReadFull(conn, payload[:size]); err != nil {
				return
			}
			v := r.controlL4(header[0], binary.BigEndian.Uint16(header[2:4]), binary.BigEndian.Uint32(header[4:]), payload[:size], "")
			binary.BigEndian.PutUint64(header[:], v)
			if _, err := conn.Write(header[:]); err != nil {
				return
			}
		}
	})
}

func dialTestControl(ctx context.Context, l Link, token []byte) net.Conn {
	cfg, err := streamtls.ClientConfig(l.Pin)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(l.Host, strconv.Itoa(l.TCPPort)))
	if err != nil {
		return nil
	}
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	conn := tls.Client(raw, cfg)
	if _, err = io.WriteString(raw, speedtest.ControlHello); err != nil {
		raw.Close()
		return nil
	}
	if err = conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil
	}
	if _, err = conn.Write(token); err != nil {
		raw.Close()
		return nil
	}
	var ack [1]byte
	if _, err = io.ReadFull(conn, ack[:]); err != nil || ack[0] != 1 {
		raw.Close()
		return nil
	}
	return conn
}

// One request in flight per test job. Never reuse a partially read stream.
func sendTestControl(ctx context.Context, c net.Conn, cmd byte, arg uint16, nonce [4]byte, payload []byte) (int64, bool) {
	if ctx.Err() != nil || len(payload) > 64 {
		return 0, false
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	msg := binary.BigEndian.AppendUint16([]byte{cmd, byte(len(payload))}, arg)
	msg = append(msg, nonce[:]...)
	msg = append(msg, payload...)
	if _, err := c.Write(msg); err == nil {
		if _, err = io.ReadFull(c, msg[:8]); err == nil {
			return int64(binary.BigEndian.Uint64(msg)), true
		}
	}
	c.Close()
	return 0, false
}

func sendTestControlJSON(ctx context.Context, c net.Conn, cmd byte, arg uint16, nonce [4]byte, payload []byte) ([]byte, bool) {
	if ctx.Err() != nil || len(payload) > 64 {
		return nil, false
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	msg := binary.BigEndian.AppendUint16([]byte{cmd, byte(len(payload))}, arg)
	msg = append(msg, nonce[:]...)
	msg = append(msg, payload...)
	if _, err := c.Write(msg); err == nil {
		var lenHdr [2]byte
		if _, err = io.ReadFull(c, lenHdr[:]); err == nil {
			n := int(binary.BigEndian.Uint16(lenHdr[:]))
			if n <= 4096 {
				buf := make([]byte, n)
				if _, err = io.ReadFull(c, buf); err == nil {
					return buf, true
				}
			}
		}
	}
	c.Close()
	return nil, false
}

func sendTCPReport(ctx context.Context, l Link, token []byte, nonce [4]byte, data []byte) {
	if len(data) > 65535 || ctx.Err() != nil {
		return
	}
	conn := dialTestControl(ctx, l, token)
	if conn == nil {
		return
	}
	defer conn.Close()
	hdr := binary.BigEndian.AppendUint16([]byte{ctlReport, 0}, uint16(len(data)))
	hdr = append(hdr, nonce[:]...)
	if _, err := conn.Write(hdr); err == nil {
		_, _ = conn.Write(data)
	}
}
