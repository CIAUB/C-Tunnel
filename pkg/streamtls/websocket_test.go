package streamtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const websocketTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const websocketTestProtocol = "websocket-test"

type websocketFirstWrite struct {
	net.Conn
	first  []byte
	writes int
}

func (c *websocketFirstWrite) Write(p []byte) (int, error) {
	c.writes++
	if c.first == nil {
		c.first = bytes.Clone(p)
	}
	return c.Conn.Write(p)
}

func websocketTestConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	path := filepath.Join(t.TempDir(), IdentityFilename)
	pin, err := EnsureIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ServerConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ClientConfig(pin)
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

func TestProtectedWebSocketHandshakeAndHalfClose(t *testing.T) {
	server, client := websocketTestConfig(t)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	wire := &websocketFirstWrite{Conn: a}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	peerResult := make(chan error, 1)
	peerConn := make(chan net.Conn, 1)
	go func() {
		peer, err := WrapWebSocket(ctx, b, server, true, websocketTestToken, websocketTestProtocol, Options{Padding: 16})
		peerConn <- peer
		peerResult <- err
	}()
	conn, err := WrapWebSocket(ctx, wire, client, false, websocketTestToken, websocketTestProtocol, Options{Padding: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer := <-peerConn
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if len(wire.first) != 32 || bytes.Contains(wire.first, []byte(websocketTestToken)) {
		t.Fatal("first write is not a standalone X25519 key share")
	}
	type exporter interface {
		ExportKeyingMaterial(string, []byte, int) ([]byte, error)
	}
	localKey, err := conn.(exporter).ExportKeyingMaterial("test label", []byte("application context"), 32)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := peer.(exporter).ExportKeyingMaterial("test label", []byte("application context"), 32)
	if err != nil || !bytes.Equal(localKey, peerKey) {
		t.Fatalf("endpoints derived different keys: %v", err)
	}
	differentKey, err := conn.(exporter).ExportKeyingMaterial("other label", []byte("application context"), 32)
	if err != nil || bytes.Equal(localKey, differentKey) {
		t.Fatalf("exporter did not separate application labels: %v", err)
	}
	type halfCloser interface{ CloseWrite() error }
	message := bytes.Repeat([]byte("encrypted websocket stream"), 4096)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
	go func() {
		_, err := conn.Write(message)
		if err == nil {
			err = conn.(halfCloser).CloseWrite()
		}
		peerResult <- err
	}()
	data, err := io.ReadAll(peer)
	if err != nil || !bytes.Equal(data, message) {
		t.Fatalf("half-close: got %d bytes, %v", len(data), err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := peer.Write([]byte("reply after FIN"))
		if err == nil {
			err = peer.(halfCloser).CloseWrite()
		}
		peerResult <- err
	}()
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != "reply after FIN" {
		t.Fatalf("after local FIN, read %q, %v", reply, err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
}

func TestProtectedWebSocketRejectsWrongCredentials(t *testing.T) {
	server, client := websocketTestConfig(t)
	_, wrongPin := websocketTestConfig(t)
	for _, tc := range []struct {
		name     string
		token    string
		protocol string
		config   *tls.Config
	}{
		{"token", "wrong-token-for-connection", websocketTestProtocol, client},
		{"pin", websocketTestToken, websocketTestProtocol, wrongPin},
		{"protocol", websocketTestToken, "different-protocol", client},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			timeout := 3 * time.Second
			if tc.name == "protocol" {
				// A mismatched protocol derives a uniformly random 16-bit length mask;
				// ~12% of the time the decoded length falls in (actualSize, wsMaxResponse],
				// so the client waits for more bytes until the handshake deadline.
				timeout = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			serverErr := make(chan error, 1)
			go func() {
				conn, err := WrapWebSocket(ctx, b, server, true, websocketTestToken, websocketTestProtocol, Options{})
				if conn != nil {
					conn.Close()
				}
				serverErr <- err
			}()
			wire := &websocketFirstWrite{Conn: a}
			conn, err := WrapWebSocket(ctx, wire, tc.config, false, tc.token, tc.protocol, Options{})
			if err == nil || conn != nil || (tc.name != "protocol" && errors.Is(err, context.DeadlineExceeded)) {
				t.Fatalf("authentication failure returned connection %v, error %v", conn, err)
			}
			listenerErr := <-serverErr
			if listenerErr == nil {
				t.Fatal("listener accepted the peer")
			}
			if tc.name == "token" && !strings.Contains(listenerErr.Error(), "invalid WebSocket token confirmation") {
				t.Fatalf("mismatched token did not fail Finished verification: %v", listenerErr)
			}
			if tc.name == "pin" && wire.writes != 1 {
				t.Fatalf("client sent %d messages to an unpinned server", wire.writes)
			}
		})
	}
}

type webSocketCorruptConn struct {
	net.Conn
	corrupt bool
}

func (c *webSocketCorruptConn) Write(p []byte) (int, error) {
	if c.corrupt {
		p = bytes.Clone(p)
		p[len(p)-1] ^= 1
	}
	return c.Conn.Write(p)
}

func TestProtectedWebSocketRejectsCorruptRecord(t *testing.T) {
	server, client := websocketTestConfig(t)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	wire := &webSocketCorruptConn{Conn: a}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	peerResult := make(chan error, 1)
	go func() {
		peer, err := WrapWebSocket(ctx, b, server, true, websocketTestToken, websocketTestProtocol, Options{})
		if err == nil {
			defer peer.Close()
			_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			var payload [1]byte
			n, readErr := peer.Read(payload[:])
			if n != 0 || readErr == nil || errors.Is(readErr, io.EOF) {
				err = errors.New("corrupted record delivered bytes or reported orderly EOF")
			} else if timeout, ok := readErr.(net.Error); ok && timeout.Timeout() {
				err = readErr
			}
		}
		peerResult <- err
	}()
	conn, err := WrapWebSocket(ctx, wire, client, false, websocketTestToken, websocketTestProtocol, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wire.corrupt = true
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("authenticated data")); err != nil {
		t.Fatal(err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
}
