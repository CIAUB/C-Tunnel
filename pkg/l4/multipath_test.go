package l4

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"ctunnel/pkg/hostip"
)

func TestMultiIPCarrierSocketPair(t *testing.T) {
	for _, transport := range []string{"tcp", "ws", "stealth-tcp", "stealth-ws", "udpmux", "game-kcp", "game-udp", "quic-datagram"} {
		t.Run(transport, func(t *testing.T) {
			port := freePort(t)
			server := Config{Role: "iran", Transport: transport, Port: port, Token: testToken,
				LocalIP: "127.0.0.41", RemoteIP: "127.0.0.42"}
			client := server
			client.Role, client.LocalIP, client.RemoteIP = "kharej", server.RemoteIP, server.LocalIP
			if transport == "quic-datagram" {
				server.StreamTLS, client.StreamTLS = true, true
				server.StreamIdentityPath, client.StreamPin = testStreamIdentity(t)
			}
			for _, cfg := range []*Config{&server, &client} {
				var err error
				cfg.Path, err = hostip.ParsePath(cfg.LocalIP, cfg.RemoteIP)
				if err != nil {
					t.Fatal(err)
				}
				if err := cfg.check(); err != nil {
					t.Fatal(err)
				}
			}
			ln, err := listen(&server)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			type result struct {
				local, peer string
				data        byte
				err         error
			}
			received := make(chan result, 1)
			go func() {
				in, err := ln.Accept()
				if err != nil {
					received <- result{err: err}
					return
				}
				defer in.Close()
				if session, ok := in.(*quicControlConn); ok {
					if err := session.acceptControl(ctx); err != nil {
						received <- result{err: err}
						return
					}
				}
				in.SetReadDeadline(time.Now().Add(4 * time.Second))
				var b [1]byte
				_, err = io.ReadFull(in, b[:])
				local, _, _ := net.SplitHostPort(in.LocalAddr().String())
				peer, _, _ := net.SplitHostPort(in.RemoteAddr().String())
				received <- result{local, peer, b[0], err}
			}()
			out, err := dial(ctx, &client)
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			out.SetWriteDeadline(time.Now().Add(4 * time.Second))
			if _, err := out.Write([]byte{0x61}); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-received:
				if got.err != nil || got.data != 0x61 || got.local != server.LocalIP || got.peer != client.LocalIP {
					t.Fatalf("observed carrier endpoints and data: %+v", got)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
