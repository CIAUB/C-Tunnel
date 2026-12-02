package l4

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

const (
	kindTCP4 = 4 // public TCP forward with authenticated IPv4 socket endpoints
	kindTCP6 = 5 // public TCP forward with authenticated IPv6 socket endpoints

	proxySignature  = "\r\n\r\n\x00\r\nQUIT\n"
	proxyPrefixSize = 16
	proxyMaxBlock   = 36 // two IPv6 addresses + two ports
)

// streamTarget carries routing and, only for an opted-in public TCP forward,
// the PROXY v2 address block. The routing port may differ from the original
// listener port. Neither address is ever used as a dial destination.
type streamTarget struct {
	kind      byte
	port      int
	endpoints [proxyMaxBlock]byte
}

func (t *streamTarget) addressBlock() []byte {
	switch t.kind {
	case kindTCP4:
		return t.endpoints[:12]
	case kindTCP6:
		return t.endpoints[:36]
	default:
		return nil
	}
}

func publicTCPTarget(port int, source, destination netip.AddrPort) (streamTarget, error) {
	t := streamTarget{port: port}
	src, dst := source.Addr().Unmap(), destination.Addr().Unmap()
	if !src.IsValid() || !dst.IsValid() || src.Is4() != dst.Is4() || source.Port() == 0 || destination.Port() == 0 {
		return t, errors.New("invalid accepted TCP socket endpoints")
	}
	t.kind = kindTCP6
	if src.Is4() {
		t.kind = kindTCP4
	}
	block := t.addressBlock()
	size := (len(block) - 4) / 2
	copy(block[:size], src.AsSlice())
	copy(block[size:2*size], dst.AsSlice())
	binary.BigEndian.PutUint16(block[2*size:], source.Port())
	binary.BigEndian.PutUint16(block[2*size+2:], destination.Port())
	return t, nil
}

func (t *streamTarget) proxyHeader(buf *[proxyPrefixSize + proxyMaxBlock]byte) []byte {
	block := t.addressBlock()
	copy(buf[:], proxySignature)
	buf[12], buf[13] = 0x21, 0x11 // v2 PROXY, INET STREAM
	if t.kind == kindTCP6 {
		buf[13] = 0x21 // INET6 STREAM
	}
	binary.BigEndian.PutUint16(buf[14:16], uint16(len(block)))
	copy(buf[16:], block)
	return buf[:proxyPrefixSize+len(block)]
}

func (c *Config) forwardTarget(user net.Conn, port int) (streamTarget, error) {
	if c.SendRealClientIP {
		src, srcOK := user.RemoteAddr().(*net.TCPAddr)
		dst, dstOK := user.LocalAddr().(*net.TCPAddr)
		if !srcOK || !dstOK {
			return streamTarget{}, errors.New("expected an accepted TCP connection")
		}
		return publicTCPTarget(port, src.AddrPort(), dst.AddrPort())
	}
	return streamTarget{kind: kindTCP, port: port}, nil
}

// Bind opt-in to the peer proof so a mismatched or older peer cannot
// accidentally relay an application-supplied first record as a PROXY header.
func (c *Config) authTransport() string {
	if c.SendRealClientIP {
		return c.Transport + "/proxy-v2"
	}
	return c.Transport
}
