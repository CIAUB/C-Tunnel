package localproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func setupProxyNotify(t *testing.T) *net.UnixConn {
	t.Helper()
	previousDir := Dir
	Dir = t.TempDir()
	t.Cleanup(func() { Dir = previousDir })
	// unix socket names have a smaller limit than filesystem paths.
	dir, err := os.MkdirTemp("", "ct-notify-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "notify")
	receiver, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { receiver.Close() })
	t.Setenv("NOTIFY_SOCKET", socket)
	return receiver
}

func startManagedProxy(t *testing.T, receiver *net.UnixConn) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("proxy exited: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("proxy failed to stop")
		}
	})
	var b [64]byte
	receiver.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := receiver.ReadFromUnix(b[:])
	if err != nil || string(b[:n]) != "READY=1" {
		t.Fatalf("readiness datagram = %q, %v", b[:n], err)
	}
}

func TestReadinessRollbackOnOccupiedTCP(t *testing.T) {
	for _, kind := range []Kind{HTTP, SOCKS5} {
		t.Run(string(kind), func(t *testing.T) {
			receiver := setupProxyNotify(t)
			occupied, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer occupied.Close()
			previous := Config{Enabled: true, Type: HTTP, Port: freePort(t), BindScope: BindLoopback}
			if err := Save(previous); err != nil {
				t.Fatal(err)
			}
			n := 0
			manage := func(args ...string) error {
				if args[0] != "restart" {
					return nil
				}
				n++
				if n == 1 {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					return Run(ctx)
				}
				if Load() != previous {
					t.Fatal("recovery started before previous settings were restored")
				}
				// A failed bind must not queue a READY that can be consumed
				// by the subsequent recovery start.
				receiver.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				if _, _, err := receiver.ReadFromUnix(make([]byte, 64)); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("unexpected notification from failed service: %v", err)
				}
				startManagedProxy(t, receiver)
				return nil
			}
			unit := filepath.Join(Dir, unitName)
			next := Config{Type: kind, Port: occupied.Addr().(*net.TCPAddr).Port, BindScope: BindLoopback}
			if err := enableService(next, unit, manage); !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("startup error = %v, want EADDRINUSE", err)
			}
			if n != 2 {
				t.Fatalf("restart attempts = %d, want 2", n)
			}
			data, err := os.ReadFile(unit)
			if err != nil || !strings.Contains(string(data), "\nType=notify\n") {
				t.Fatalf("installed unit does not wait for readiness: %v", err)
			}
			conn, err := net.DialTimeout("tcp4", previous.Addr(), 2*time.Second)
			if err != nil {
				t.Fatalf("recovered proxy failed to listen: %v", err)
			}
			conn.Close()
		})
	}
}

func TestSOCKSReadinessWithOccupiedUDP(t *testing.T) {
	receiver := setupProxyNotify(t)
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.LocalAddr().(*net.UDPAddr).Port
	c := Config{Enabled: true, Type: SOCKS5, Port: port, BindScope: BindLoopback}
	if err := Save(c); err != nil {
		t.Fatal(err)
	}
	startManagedProxy(t, receiver)
	conn, err := net.DialTimeout("tcp4", c.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var hello [2]byte
	if _, err := io.ReadFull(conn, hello[:]); err != nil || hello != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting = %x, %v", hello, err)
	}
	if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("UDP ASSOCIATE reply = %x, %v", reply, err)
	}
	if relay := int(binary.BigEndian.Uint16(reply[8:])); relay == port || relay == 0 {
		t.Fatalf("advertised fallback UDP port = %d, occupied = %d", relay, port)
	}
}
