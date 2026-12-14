//go:build linux

package l4

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestGamingIPv6TrafficClass(t *testing.T) {
	c, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer c.Close()
	applyGamingUDPQoS(c)
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var class, discovery int
	var readErr error
	if err = raw.Control(func(fd uintptr) {
		class, readErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS)
		if readErr == nil {
			discovery, readErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER)
		}
	}); err != nil || readErr != nil || class != 0xb8 || discovery != unix.IPV6_PMTUDISC_DO {
		t.Fatalf("IPv6 gaming socket: class=%#x discovery=%d errors=%v/%v", class, discovery, err, readErr)
	}
}
