package atlas

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Linux can segment and aggregate independently authenticated wire packets.
// The peer still sees normal UDP. Disable aggregation if the kernel lacks it.
func (p *packets) enableGRO() {
	raw, err := p.conn.SyscallConn()
	if err != nil {
		return
	}
	var ok bool
	err = raw.Control(func(fd uintptr) { ok = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) == nil })
	if err == nil && ok {
		p.group = make([]byte, 65536)
	}
}

func (p *packets) readGroup() (int, error) {
	for {
		n, oob, flags, from, err := p.conn.ReadMsgUDPAddrPort(p.group, p.control[:])
		if err != nil {
			return 0, err
		}
		if n == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			continue
		}
		size := n
		for c := p.control[:oob]; len(c) > 0; {
			h, b, next, e := unix.ParseOneSocketControlMessage(c)
			if e != nil {
				size = 0
				break
			}
			if h.Level == unix.IPPROTO_UDP && h.Type == unix.UDP_GRO && len(b) >= 4 {
				size = int(binary.NativeEndian.Uint32(b))
			}
			c = next
		}
		if size <= 0 || size > wireSize || n > size*len(p.msg) {
			continue
		}
		p.peer = from
		count := 0
		for start := 0; start < n; start += size {
			body := p.group[start:min(start+size, n)]
			p.msg[count].Buffers[0] = body
			p.msg[count].N = len(body)
			count++
		}
		return count, nil
	}
}

// Only combine runs with equal wire lengths and at most one short tail.
// A failed send leaves all datagrams available for normal batch I/O.
func (p *packets) writeGroup(start, n int, peer netip.AddrPort) int {
	if p.noGSO || n-start < 3 {
		return 0
	}
	size := len(p.msg[start].Buffers[0])
	end := start + 1
	for end < n && len(p.msg[end].Buffers[0]) <= size {
		end++
		if len(p.msg[end-1].Buffers[0]) < size {
			break
		}
	}
	if end-start < 3 {
		return 0
	}
	if p.group == nil {
		p.group = make([]byte, 0, sendBatch*wireSize)
		h := unix.Cmsghdr{Level: unix.IPPROTO_UDP, Type: unix.UDP_SEGMENT}
		h.SetLen(unix.CmsgLen(2))
		if _, err := binary.Encode(p.control[:], binary.NativeEndian, h); err != nil {
			p.noGSO = true
			return 0
		}
	}
	p.group = p.group[:0]
	for i := start; i < end; i++ {
		p.group = append(p.group, p.msg[i].Buffers[0]...)
	}
	binary.NativeEndian.PutUint16(p.control[unix.CmsgLen(0):], uint16(size))
	sent, _, err := p.conn.WriteMsgUDPAddrPort(p.group, p.control[:unix.CmsgSpace(2)], peer)
	if err != nil && sent == 0 {
		// Transient network errors during a path switch do not mean the
		// kernel lacks segmentation support.
		p.noGSO = errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP)
		return 0
	}
	return end - start
}
