package l4

import (
	"net"

	"github.com/xtaci/smux"
)

// carrierMux is the set of operations needed by the existing port forwarder.
type carrierMux interface {
	OpenStream() (net.Conn, error)
	AcceptStream() (net.Conn, error)
	CloseChan() <-chan struct{}
	Close() error
}

type smuxCarrier struct{ *smux.Session }

func (m smuxCarrier) OpenStream() (net.Conn, error) {
	s, err := m.Session.OpenStream()
	if err != nil {
		return nil, err
	}
	return muxStream{s}, nil
}

func (m smuxCarrier) AcceptStream() (net.Conn, error) {
	s, err := m.Session.AcceptStream()
	if err != nil {
		return nil, err
	}
	return muxStream{s}, nil
}

func newCarrierMux(conn net.Conn, dialer bool, profile string) (carrierMux, error) {
	if control, ok := conn.(*quicControlConn); ok {
		return newQUICMux(control), nil
	}
	open := smux.Server
	if dialer {
		open = smux.Client
	}
	sess, err := open(conn, smuxConfigFor(profile))
	if err != nil {
		return nil, err
	}
	return smuxCarrier{sess}, nil
}
