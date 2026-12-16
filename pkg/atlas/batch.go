package atlas

import (
	"net"
	"net/netip"
	"runtime"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// GRO can deliver 64 datagrams together. Send at most 32 per burst
// to leave room for the short tail and stay below the UDP size limit.
const batchSize = 64
const sendBatch = 32
const wireSize = 1200

// Both packages alias the same socket.Message. Keep independent read/write
// descriptors and address storage for the lifetime of the two I/O loops.
type batchConn interface {
	ReadBatch([]ipv4.Message, int) (int, error)
	WriteBatch([]ipv4.Message, int) (int, error)
}

type packets struct {
	group   []byte
	control [64]byte
	noGSO   bool
	conn    *net.UDPConn
	multi   batchConn
	msg     [batchSize]ipv4.Message
	buf     [batchSize][wireSize + 1]byte
	peer    netip.AddrPort
}

func newPackets(c *net.UDPConn) *packets {
	p := &packets{conn: c}
	if runtime.GOOS == "linux" {
		if c.LocalAddr().(*net.UDPAddr).IP.To4() != nil {
			p.multi = ipv4.NewPacketConn(c)
		} else {
			p.multi = ipv6.NewPacketConn(c)
		}
	}
	for i := range p.msg {
		p.msg[i].Buffers = [][]byte{p.buf[i][:]}
	}
	return p
}

func (p *packets) read() (int, error) {
	if p.group != nil {
		return p.readGroup()
	}
	if p.multi != nil {
		n, err := p.multi.ReadBatch(p.msg[:], 0)
		if n > 0 {
			return n, nil
		}
		if err != nil {
			p.multi = nil
		}
	}
	n, from, err := p.conn.ReadFromUDPAddrPort(p.buf[0][:])
	if err != nil {
		return 0, err
	}
	p.msg[0].N = n
	p.peer = from
	return 1, nil
}

func (p *packets) source(i int) netip.AddrPort {
	if p.multi == nil || p.group != nil {
		return p.peer
	}
	if addr, ok := p.msg[i].Addr.(*net.UDPAddr); ok {
		return addr.AddrPort()
	}
	return netip.AddrPort{}
}

// Never replay a successfully written prefix. Fall back to the socket API
// for single packets or when batch I/O is unavailable.
func (p *packets) write(n int, peer netip.AddrPort) (lost uint64) {
	start := 0
	for start < n {
		k := p.writeGroup(start, n, peer)
		if k == 0 {
			break
		}
		start += k
	}
	msgs := p.msg[start:n]
	if p.multi != nil && len(msgs) > 1 {
		if p.peer != peer {
			addr := net.UDPAddrFromAddrPort(peer)
			for i := range p.msg {
				p.msg[i].Addr = addr
			}
			p.peer = peer
		}
		for len(msgs) > 1 {
			sent, err := p.multi.WriteBatch(msgs, 0)
			if sent > 0 {
				msgs = msgs[sent:]
			}
			if err != nil || sent <= 0 {
				break
			}
		}
	}
	for i := range msgs {
		if _, err := p.conn.WriteToUDPAddrPort(msgs[i].Buffers[0], peer); err != nil {
			lost++
		}
	}
	return lost
}
