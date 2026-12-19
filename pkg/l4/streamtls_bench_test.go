package l4

import (
	"fmt"
	"io"
	"net"
	"testing"

	"ctunnel/pkg/streamtls"
)

func BenchmarkStreamCarrierRoundTrip(b *testing.B) {
	identity := streamtls.IdentityPath(b.TempDir())
	pin, err := streamtls.EnsureIdentity(identity)
	if err != nil {
		b.Fatal(err)
	}
	for _, method := range []string{"tcp", "ws", "wss"} {
		for _, secure := range []bool{false, true} {
			for _, size := range []int{64, 64 << 10} {
				b.Run(fmt.Sprintf("%s/tls=%t/bytes=%d", method, secure, size), func(b *testing.B) {
					probe, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						b.Fatal(err)
					}
					port := probe.Addr().(*net.TCPAddr).Port
					_ = probe.Close()
					server := Config{Role: "kharej", Direct: true, Transport: method, Port: port, Token: "benchmark-token-for-stream-tests", StreamTLS: secure}
					client := server
					client.Role, client.RemoteIP = "iran", "127.0.0.1"
					if secure {
						server.StreamIdentityPath = identity
						client.StreamPin = pin
					}
					for _, cfg := range []*Config{&server, &client} {
						if err := cfg.prepareStreamTLS(); err != nil {
							b.Fatal(err)
						}
					}
					ln, err := listen(&server)
					if err != nil {
						b.Fatal(err)
					}
					defer ln.Close()
					echoDone := make(chan error, 1)
					go func() {
						echoDone <- echoCarrier(b, &server, ln, size)
					}()
					conn, _, err := dialAndHandshake(b.Context(), &client, nil, [runIDLen]byte{})
					if err != nil {
						b.Fatal(err)
					}
					defer conn.Close()
					payload := make([]byte, size)
					b.SetBytes(int64(2 * size))
					b.ReportAllocs()
					for b.Loop() {
						if _, err := conn.Write(payload); err != nil {
							b.Fatal(err)
						}
						if _, err := io.ReadFull(conn, payload); err != nil {
							b.Fatal(err)
						}
					}
					closeWrite(conn)
					if err := <-echoDone; err != nil {
						b.Fatal(err)
					}
				})
			}
		}
	}
}

func echoCarrier(b *testing.B, cfg *Config, ln listener, size int) error {
	raw, err := ln.Accept()
	if err != nil {
		return err
	}
	conn, _, _, err := cfg.acceptCarrier(b.Context(), raw, nil)
	if err != nil {
		_ = raw.Close()
		return err
	}
	defer conn.Close()
	payload := make([]byte, size)
	for {
		n, err := io.ReadFull(conn, payload)
		if err != nil {
			if n == 0 && (err == io.EOF || err == io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		if _, err := conn.Write(payload); err != nil {
			return err
		}
	}
}
