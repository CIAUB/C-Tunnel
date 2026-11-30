package l4

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/quic-go"

	"ctunnel/pkg/streamtls"
)

func TestQUICCarrierHandshakeAndHalfClose(t *testing.T) {
	for _, profile := range []struct {
		name string
		obfs bool
		cc   string
	}{
		{name: "plain-reno", cc: "reno"},
		{name: "plain-bbr", cc: "bbr"},
		{name: "obfuscated-bbr", obfs: true, cc: "bbr"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			identity, pin := testStreamIdentity(t)
			serverTLS, err := streamtls.ServerConfig(identity)
			if err != nil {
				t.Fatal(err)
			}
			clientTLS, err := streamtls.ClientConfig(pin)
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{
				Token: "test quic packet authentication key", streamConfig: serverTLS,
				QUICObfuscate: profile.obfs, QUICCongestion: profile.cc,
			}
			ln, err := listenQUIC(&cfg, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			cfg.streamConfig = clientTLS
			client, err := dialQUIC(ctx, &cfg, ln.(*quicListener).Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			// A peer that completed TLS but has written no stream data must
			// be returned to the application's admission loop immediately.
			c := client.(*quicControlConn)
			accepted := make(chan net.Conn, 1)
			acceptErr := make(chan error, 1)
			go func() {
				peer, err := ln.Accept()
				if err != nil {
					acceptErr <- err
					return
				}
				accepted <- peer
			}()
			var server *quicControlConn
			select {
			case peer := <-accepted:
				server = peer.(*quicControlConn)
			case err := <-acceptErr:
				t.Fatal(err)
			case <-ctx.Done():
				t.Fatal("accept blocked waiting for control stream data")
			}
			defer server.Close()
			state := server.peer.ConnectionState()
			if state.TLS.Version != tls.VersionTLS13 || state.TLS.NegotiatedProtocol != quicALPN ||
				!state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
				t.Fatalf("unexpected QUIC connection state: %+v", state)
			}
			deadline, _ := ctx.Deadline()
			_ = c.SetDeadline(deadline)
			const request = "control"
			if _, err := c.Write([]byte(request)); err != nil {
				t.Fatal(err)
			}
			if err := server.acceptControl(ctx); err != nil {
				t.Fatal(err)
			}
			_ = server.SetDeadline(deadline)
			message := make([]byte, len(request))
			if _, err := io.ReadFull(server, message); err != nil || string(message) != request {
				t.Fatalf("control = %q, %v", message, err)
			}

			stream, err := c.peer.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			send := newQUICStreamConn(stream, c.peer)
			defer send.Close()
			_ = send.SetDeadline(deadline)
			if _, err := send.Write([]byte("send side")); err != nil {
				t.Fatal(err)
			}
			if err := send.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			stream, err = server.peer.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			recv := newQUICStreamConn(stream, server.peer)
			defer recv.Close()
			_ = recv.SetDeadline(deadline)
			payload, err := io.ReadAll(recv)
			if err != nil || string(payload) != "send side" {
				t.Fatalf("data after sender FIN = %q, %v", payload, err)
			}
			if _, err := recv.Write([]byte("receive side")); err != nil {
				t.Fatal(err)
			}
			if err := recv.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			payload, err = io.ReadAll(send)
			if err != nil || string(payload) != "receive side" {
				t.Fatalf("data after receiver FIN = %q, %v", payload, err)
			}
		})
	}
}

func TestQUICCarrierPacketAndCongestionLimits(t *testing.T) {
	normal := quicConfig(&Config{})
	explicitReno := quicConfig(&Config{QUICCongestion: "reno"})
	if normal.InitialPacketSize != 1200 || normal.MaxPacketSize != 0 || normal.DisablePathMTUDiscovery ||
		normal.CongestionControl != quic.CongestionControlReno || explicitReno.CongestionControl != quic.CongestionControlReno {
		t.Fatalf("default QUIC transport parameters = %+v", normal)
	}
	obfuscated := quicConfig(&Config{QUICObfuscate: true, QUICCongestion: "bbr"})
	if obfuscated.InitialPacketSize != 1200 || obfuscated.MaxPacketSize != 1200 ||
		!obfuscated.DisablePathMTUDiscovery || obfuscated.CongestionControl != quic.CongestionControlBBR ||
		quicOuterPacketMax+40+8 > 1280 {
		t.Fatalf("obfuscated QUIC transport parameters = %+v, outer UDP length = %d", obfuscated, quicOuterPacketMax)
	}
}

type quicTestPacketSocket struct {
	quicPacketSocket
	read    [][]byte
	written [][]byte
}

var quicTestPacketAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000}

func (c *quicTestPacketSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(c.read) == 0 {
		return 0, nil, io.EOF
	}
	packet := c.read[0]
	c.read = c.read[1:]
	return copy(p, packet), quicTestPacketAddr, nil
}

func (c *quicTestPacketSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.written = append(c.written, bytes.Clone(p))
	return len(p), nil
}

func TestQUICPacketAuthenticationAndSize(t *testing.T) {
	send, receive, wrong := &quicTestPacketSocket{}, &quicTestPacketSocket{}, &quicTestPacketSocket{}
	const token = "test quic packet authentication key"
	open := func(socket quicPacketSocket, token string, dialer bool) *quicPacketConn {
		t.Helper()
		packet, err := newQUICPacketConn(socket, token, dialer)
		if err != nil {
			t.Fatal(err)
		}
		return packet
	}
	client, server, outsider := open(send, token, true), open(receive, token, false), open(wrong, "wrong token", true)
	if _, bypassesAuthentication := any(client).(quic.OOBCapablePacketConn); bypassesAuthentication {
		t.Fatal("QUIC could bypass packet authentication via OOB methods")
	}
	payload := bytes.Repeat([]byte{0x42}, 1200)
	for _, conn := range []*quicPacketConn{client, client, server, outsider} {
		if n, err := conn.WriteTo(payload, quicTestPacketAddr); err != nil || n != len(payload) {
			t.Fatalf("accepted %d bytes: %v", n, err)
		}
	}
	if n, err := client.WriteTo(make([]byte, 1201), quicTestPacketAddr); n != 0 || !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("accepted oversized payload (%d bytes): %v", n, err)
	}
	first, second := send.written[0], send.written[1]
	if len(first) != 1228 || bytes.Equal(first, second) || bytes.Contains(first, payload) {
		t.Fatal("expected distinct, opaque 1228-byte UDP payloads")
	}
	tampered := bytes.Clone(first)
	tampered[50] ^= 1
	receive.read = [][]byte{
		tampered, wrong.written[0], receive.written[0], append(bytes.Clone(first), 0), second,
	}
	buf := make([]byte, 1200)
	if n, addr, err := server.ReadFrom(buf); n != len(payload) || addr != quicTestPacketAddr ||
		err != nil || !bytes.Equal(buf, payload) || len(receive.read) != 0 {
		t.Fatalf("authenticated read = %d, %v, %v with %d packets left", n, addr, err, len(receive.read))
	}
	send.read = [][]byte{first, receive.written[0]}
	if n, _, err := client.ReadFrom(buf); n != len(payload) || err != nil || !bytes.Equal(buf, payload) || len(send.read) != 0 {
		t.Fatalf("return-path authenticated read = %d, %v with %d packets left", n, err, len(send.read))
	}
}
