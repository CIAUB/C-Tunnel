package l4

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

func publicTCPDomain(transport string) string {
	return strings.TrimSuffix(transport, "/proxy-v2") + "/public-tcp-v1"
}

const (
	kindPublicTCP = 6
	kindRequestIP = 7
	kindPublicRaw = 8 // public ingress declined address disclosure
	kindTCP4      = 4 // public TCP forward with authenticated IPv4 socket endpoints
	kindTCP6      = 5 // public TCP forward with authenticated IPv6 socket endpoints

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
	if t.kind == kindPublicRaw {
		// LOCAL / UNSPEC: a PROXY-aware backend consumes this trusted prefix
		// before application data, even if that data resembles another header.
		buf[12], buf[13], buf[14], buf[15] = 0x20, 0, 0, 0
		return buf[:proxyPrefixSize]
	}
	buf[12], buf[13] = 0x21, 0x11 // v2 PROXY, INET STREAM
	if t.kind == kindTCP6 {
		buf[13] = 0x21 // INET6 STREAM
	}
	binary.BigEndian.PutUint16(buf[14:16], uint16(len(block)))
	copy(buf[16:], block)
	return buf[:proxyPrefixSize+len(block)]
}

func (c *Config) forwardTarget(user net.Conn, port int) (streamTarget, error) {
	if !c.realClientIP() {
		return streamTarget{kind: kindPublicRaw, port: port}, nil
	}
	src, srcOK := user.RemoteAddr().(*net.TCPAddr)
	dst, dstOK := user.LocalAddr().(*net.TCPAddr)
	if !srcOK || !dstOK {
		return streamTarget{}, errors.New("expected an accepted TCP connection")
	}
	return publicTCPTarget(port, src.AddrPort(), dst.AddrPort())
}

func (c *Config) realClientIP() bool {
	if c.RealClientIPEnabled != nil {
		return c.RealClientIPEnabled()
	}
	return c.SendRealClientIP
}

// CT4v3 peers bind opt-in to their handshake proof.
func (c *Config) authTransport() string {
	if c.realClientIP() {
		return c.Transport + "/proxy-v2"
	}
	return c.Transport
}

// A new public TCP stream starts with an authenticated offer containing a fresh
// challenge. Bind the backend's choice and endpoints to this particular offer.
// An observer cannot solicit client addresses by changing a plaintext flag.
func (t *streamTarget) wireBlock() []byte {
	if t.kind == kindPublicTCP {
		return t.endpoints[:16]
	}
	return t.addressBlock()
}

func (t *streamTarget) replyAuth(auth *sessionAuth) *sessionAuth {
	reply := &sessionAuth{}
	auth.sumInto(reply.key[:], publicStreamDomain, t.wireBlock(), partTerminator)
	return reply
}

func (c *Config) writeTarget(st net.Conn, auth *sessionAuth, target streamTarget) error {
	if target.kind == kindPublicRaw {
		if auth == nil || !auth.publicTCP {
			if auth != nil && auth.legacyProxy {
				return ErrUnsealedTarget
			}
			target.kind = kindTCP
		}
		return writeHeaderAuth(st, auth, target)
	}
	if target.addressBlock() == nil {
		return writeHeaderAuth(st, auth, target)
	}
	if auth == nil || !auth.publicTCP {
		if auth == nil || !auth.legacyProxy {
			return ErrUnsealedTarget
		}
		return writeHeaderAuth(st, auth, target)
	}
	// A v4 offer requires an authenticated peer reply and may also require
	// an endpoint record. Bound the entire exchange like a peer handshake.
	_ = st.SetDeadline(time.Now().Add(handshakeTimeout))
	offer := streamTarget{kind: kindPublicTCP, port: target.port}
	if _, err := rand.Read(offer.wireBlock()); err != nil {
		return err
	}
	if err := writeHeaderAuth(st, auth, offer); err != nil {
		return err
	}
	sub := offer.replyAuth(auth)
	reply, err := readHeaderAuth(st, sub)
	if err != nil {
		return err
	}
	if reply.port != target.port {
		return ErrUnsealedTarget
	}
	switch reply.kind {
	case kindTCP:
		return nil
	case kindRequestIP:
		return writeHeaderAuth(st, sub, target)
	default:
		return ErrUnsealedTarget
	}
}

func (c *Config) readTarget(st net.Conn, auth *sessionAuth) (streamTarget, error) {
	target, err := readHeaderAuth(st, auth)
	if err != nil {
		return streamTarget{}, err
	}
	if target.kind == kindPublicRaw {
		if auth == nil || !auth.publicTCP {
			return streamTarget{}, ErrUnsealedTarget
		}
		if !c.realClientIP() {
			target.kind = kindTCP
		}
		return target, nil
	}
	if target.kind != kindPublicTCP {
		if target.addressBlock() != nil {
			if auth == nil || !auth.legacyProxy {
				return streamTarget{}, ErrUnsealedTarget
			}
			if !c.realClientIP() {
				target.kind = kindTCP
			}
		} else if target.kind == kindTCP && (auth == nil || !auth.publicTCP && !auth.legacyProxy) && c.realClientIP() {
			// A pre-upgrade carrier cannot distinguish public streams from local ones.
			return streamTarget{}, ErrUnsealedTarget
		}
		return target, nil
	}
	if auth == nil || !auth.publicTCP {
		return streamTarget{}, ErrUnsealedTarget
	}
	_ = st.SetDeadline(time.Now().Add(handshakeTimeout))
	defer st.SetDeadline(time.Time{})
	sub := target.replyAuth(auth)
	reply := streamTarget{kind: kindTCP, port: target.port}
	if c.realClientIP() {
		reply.kind = kindRequestIP
	}
	if err := writeHeaderAuth(st, sub, reply); err != nil {
		return streamTarget{}, err
	}
	if reply.kind == kindTCP {
		return reply, nil
	}
	endpoints, err := readHeaderAuth(st, sub)
	if err != nil {
		return streamTarget{}, err
	}
	if endpoints.addressBlock() == nil || endpoints.port != target.port {
		return streamTarget{}, ErrUnsealedTarget
	}
	return endpoints, nil
}
