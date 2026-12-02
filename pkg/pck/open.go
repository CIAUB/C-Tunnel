package pck

import "net"

// Options configures the raw IPv4 carrier opened by ListenWithOptions or DialWithOptions.
type Options struct {
	// Handshake requires a TCP three-way handshake before carrying datagrams.
	Handshake bool
	// PeerIP optionally scopes a handshake listener to one remote IPv4 address.
	PeerIP string
	// LocalIP selects an IPv4 address assigned to the chosen egress interface.
	LocalIP string
	// StrictPath limits captured segments to the configured local and peer address pair.
	StrictPath bool
	// DisableRSTGuard leaves the kernel firewall unchanged.
	DisableRSTGuard bool
}

// Listen opens the server end of a pck carrier: segments addressed to TCP port
// on this machine are read off the wire, whoever sends them.
func Listen(port uint16, token string) (net.PacketConn, error) {
	return newPckConn(true, port, PcapCarrier{Port: port, Token: token}, Options{})
}

// Dial opens the client end toward the server at peerIP and TCP port.
func Dial(peerIP string, port uint16, token string) (net.PacketConn, error) {
	return newPckConn(false, port, PcapCarrier{Port: port, Token: token, PeerIP: peerIP}, Options{})
}

// ListenWithOptions opens a listener on the given local TCP port.
func ListenWithOptions(port uint16, token string, options Options) (net.PacketConn, error) {
	return newPckConn(true, port, PcapCarrier{Port: port, Token: token, PeerIP: options.PeerIP}, options)
}

// DialWithOptions opens the client carrier toward peerIP and port.
func DialWithOptions(peerIP string, port uint16, token string, options Options) (net.PacketConn, error) {
	return newPckConn(false, port, PcapCarrier{Port: port, Token: token, PeerIP: peerIP}, options)
}
