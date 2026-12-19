package l4

import (
	"errors"
	"net"

	"ctunnel/pkg/atlas"
	"ctunnel/pkg/catalog"
	"ctunnel/pkg/streamtls"
)

// Both sides reach this point only after pinned TLS and token authentication.
// A fresh exporter also separates UDP keys across TCP reconnects.
func (cfg *Config) authenticatedMux(conn net.Conn, dialer bool, st *Stats) (carrierMux, error) {
	if cfg.Transport == catalog.MethodHelios {
		return newHeliosMux(conn, dialer)
	}
	if cfg.Transport != catalog.MethodAtlas {
		return newCarrierMux(conn, dialer, cfg.Profile)
	}
	key, err := streamtls.ExportKeyingMaterial(conn, "EXPORTER-C-Tunnel-Atlas-1", nil, 32)
	if err != nil {
		return nil, err
	}
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("Atlas requires TCP control")
	}
	addr := &net.UDPAddr{IP: local.IP, Zone: local.Zone, Port: local.Port}
	if dialer {
		addr.Port = 0
	}
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	sess, err := atlas.New(conn, dialer, udp, key)
	if err != nil {
		udp.Close()
		return nil, err
	}
	st.atlas.Store(sess)
	go func() {
		<-sess.CloseChan()
		st.atlas.CompareAndSwap(sess, nil)
	}()
	return sess, nil
}

// AtlasStatus reports the current authenticated session, including TCP fallback.
func (st *Stats) AtlasStatus() (string, atlas.Snapshot) {
	s := st.atlas.Load()
	if s == nil {
		return "", atlas.Snapshot{}
	}
	current := s.Stats()
	if current.UDPActive {
		return "udp", current
	}
	return "tcp", current
}

func datagramFlow(conn net.Conn, requester bool) (net.Conn, error) {
	if stream, ok := conn.(*atlas.Stream); ok {
		if err := stream.SetDatagramMode(); err != nil {
			stream.Close()
			return nil, err
		}
		return stream, nil
	}
	return quicDatagramFlow(conn, requester)
}
