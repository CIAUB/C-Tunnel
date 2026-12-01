//go:build !linux

package tcpmss

import "net"

func TCPByteCounts(net.Conn) (uint64, uint64, bool) { return 0, 0, false }
