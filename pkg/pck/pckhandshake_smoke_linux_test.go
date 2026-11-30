//go:build linux

package pck

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestPckRawHandshakeLoopback(t *testing.T) {
	if os.Getenv("CT_TEST_RAW_LOOPBACK") != "1" {
		t.Skip("requires a dedicated loopback namespace and CAP_NET_RAW")
	}
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	options := Options{
		Handshake: true, PeerIP: "127.0.0.1", LocalIP: "127.0.0.1", DisableRSTGuard: true,
	}
	server, err := ListenWithOptions(uint16(port), "isolated-loopback-pck-test", options)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := DialWithOptions("127.0.0.1", uint16(port), "isolated-loopback-pck-test", options)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	deadline := time.Now().Add(5 * time.Second)
	_ = server.SetDeadline(deadline)
	_ = client.SetDeadline(deadline)
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	data := []byte("raw datagram after handshake")
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, remote, err := server.ReadFrom(buf)
		if err == nil && !bytes.Equal(buf[:n], data) {
			err = &net.AddrError{Err: "incorrect server payload", Addr: remote.String()}
		}
		if err == nil {
			_, err = server.WriteTo(buf[:n], remote)
		}
		errCh <- err
	}()

	_, err = client.WriteTo(data, target)
	if err != nil {
		t.Fatal(err)
	}
	var buf [2048]byte
	n, _, err := client.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], data) {
		t.Fatalf("raw echo got %q, %v", buf[:n], err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	if err := client.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WriteTo(data, target); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("raw write with expired deadline got %v", err)
	}
}
