// Package testport supplies port numbers for integration tests whose engines
// accept a port in a config file rather than an already-bound listener.
package testport

import (
	"errors"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
)

// Pool returns a picker for a block of 4096 ports. Keep package blocks disjoint
// and below the Linux runner's ephemeral range so concurrently running tests
// and outgoing connections don't take the port before the engine binds it.
func Pool(first int) func(testing.TB) int {
	const size = 4096
	var next atomic.Uint32
	next.Store(uint32(os.Getpid()) % size)
	return func(t testing.TB) int {
		t.Helper()
		for range size {
			port := first + int(next.Add(1)%size)
			// Match the engine's wildcard bind, including other local IPs.
			addr := ":" + strconv.Itoa(port)
			tcp, err := net.Listen("tcp", addr)
			if err == nil {
				var udp net.PacketConn
				udp, err = net.ListenPacket("udp", addr)
				tcp.Close()
				if err == nil {
					udp.Close()
					return port
				}
			}
			if !errors.Is(err, syscall.EADDRINUSE) && !errors.Is(err, syscall.EACCES) {
				t.Fatal(err)
			}
		}
		t.Fatalf("no free TCP/UDP port in test range %d–%d", first, first+size-1)
		return 0
	}
}
