package hostip

import (
	"errors"
	"net"
	"net/netip"
)

// Path is the active pair of underlay addresses. Its zero value leaves source
// address selection and peer discovery to the transport, as for old configs.
type Path struct {
	Local, Peer netip.Addr
}

func ParsePath(local, remote string) (Path, error) {
	l, lerr := netip.ParseAddr(local)
	r, rerr := netip.ParseAddr(remote)
	l, r = l.Unmap(), r.Unmap()
	unicast := func(a netip.Addr) bool { return a.Zone() == "" && (a.IsGlobalUnicast() || a.IsLoopback()) }
	if lerr != nil || rerr != nil || l.BitLen() != r.BitLen() || !unicast(l) || !unicast(r) {
		return Path{}, errors.New("multi-IP forwarding needs a concrete local and remote address of the same family")
	}
	return Path{Local: l, Peer: r}, nil
}

func (p Path) LocalHost() string {
	if p.Local.IsValid() {
		return p.Local.String()
	}
	return ""
}

func (p Path) TCPSource() net.Addr {
	if p.Local.IsValid() {
		return &net.TCPAddr{IP: p.Local.AsSlice()}
	}
	return nil
}

func (p Path) UDPSource(port int) *net.UDPAddr {
	return &net.UDPAddr{IP: p.Local.AsSlice(), Port: port}
}

func (p Path) Accepts(addr net.Addr) bool {
	if !p.Peer.IsValid() {
		return true
	}
	remote, err := netip.ParseAddrPort(addr.String())
	return err == nil && remote.Addr().Unmap() == p.Peer
}
