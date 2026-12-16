package conntest

import (
	"context"
	"encoding/hex"
	"net"
	"syscall"
	"time"
)

// PathMTU finds the largest IP packet that reaches the responder and comes back
// without fragmentation, by sending UDP probes with the Don't Fragment bit set.
// It returns 0 if nothing came back.
func PathMTU(ctx context.Context, l Link) int {
	token, err := hex.DecodeString(l.TokenHex)
	if err != nil || len(token) != tokenLen {
		return 0
	}
	family := network("udp", l.Host)
	overhead, level, option := 28, syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER
	if family == "udp6" {
		overhead, level, option = 48, syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER
	}
	c, err := net.ListenUDP(family, nil)
	if err != nil {
		return 0
	}
	defer c.Close()
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), level, option, syscall.IP_PMTUDISC_PROBE)
		})
	}
	dst := &net.UDPAddr{IP: net.ParseIP(l.Host), Port: l.UDPPort}
	buf := make([]byte, 2048)
	try := func(mtu int) bool {
		pkt := make([]byte, mtu-overhead) // IP + UDP headers
		copy(pkt[len(pkt)-tokenLen:], token)
		for attempt := 0; attempt < 3; attempt++ {
			if _, err := c.WriteToUDP(pkt, dst); err != nil {
				return false
			}
			_ = c.SetReadDeadline(time.Now().Add(450 * time.Millisecond))
			for {
				n, _, err := c.ReadFromUDP(buf)
				if err != nil {
					break
				}
				if n == len(pkt) {
					return true
				}
			}
			if ctx.Err() != nil {
				return false
			}
		}
		return false
	}
	return searchPMTU(ctx, try, nil)
}
