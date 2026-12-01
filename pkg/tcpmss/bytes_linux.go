//go:build linux

package tcpmss

import (
	"net"

	"golang.org/x/sys/unix"
)

// TCPByteCounts reports received and peer-acknowledged bytes on a TCP socket.
func TCPByteCounts(c net.Conn) (uint64, uint64, bool) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return 0, 0, false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var received, acked uint64
	var ierr error
	if err := raw.Control(func(fd uintptr) {
		var info *unix.TCPInfo
		info, ierr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if ierr == nil && info != nil {
			received, acked = info.Bytes_received, info.Bytes_acked
		}
	}); err != nil || ierr != nil {
		return 0, 0, false
	}
	return received, acked, true
}
