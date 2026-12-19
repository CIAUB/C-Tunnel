package l4

import (
	"errors"
	"io"
	"net"
	"time"

	"github.com/xtaci/smux"
)

// Helios v1 carries TCP streams and length-prefixed UDP flows over a single
// authenticated TLS session. A one-way prologue selects the wire version
// before either peer opens streams. No extra round trip or UDP listener.
const heliosV1 = "HLS\x01"

func newHeliosMux(conn net.Conn, dialer bool) (carrierMux, error) {
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	open := smux.Server
	if dialer {
		open = smux.Client
		if n, err := io.WriteString(conn, heliosV1); err != nil {
			return nil, err
		} else if n != len(heliosV1) {
			return nil, io.ErrShortWrite
		}
	} else {
		var header [len(heliosV1)]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return nil, err
		}
		if string(header[:]) != heliosV1 {
			return nil, errors.New("unsupported Helios version")
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.MaxFrameSize = (16 << 10) - 8 // Fit the smux header and payload in one TLS record.
	cfg.MaxReceiveBuffer = 2 << 20
	cfg.MaxStreamBuffer = 256 << 10
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.KeepAliveTimeout = 45 * time.Second
	sess, err := open(conn, cfg)
	if err != nil {
		return nil, err
	}
	return smuxCarrier{sess}, nil
}
