package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/streamtls"

	"github.com/gorilla/websocket"
)

func TestCarrierStreamTLSPacketsAndAuthentication(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	identity := streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, kind            string
		passiveRole, dialRole string
		reverse               bool
	}{
		{name: "tcp", kind: "stealth-tcp", passiveRole: "kharej", dialRole: "iran"},
		{name: "websocket", kind: "stealth-ws", passiveRole: "kharej", dialRole: "iran"},
		{name: "reverse websocket", kind: "stealth-ws", passiveRole: "iran", dialRole: "kharej", reverse: true},
		{name: "reverse kernel", kind: "gre", passiveRole: "iran", dialRole: "kharej", reverse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			cfg := config{
				kind: tc.kind, role: tc.passiveRole, port: ln.Addr().(*net.TCPAddr).Port,
				secret: secret, profile: "eco", reverse: tc.reverse,
				streamTLS: true, streamIdentityPath: identity, streamPadding: 256,
				streamJitter: time.Millisecond,
			}
			listener, err := newRevCarrier(cfg)
			if err != nil {
				t.Fatal(err)
			}
			listenerDev := newChanDev()
			listener.dev = listenerDev
			listenDone := make(chan struct{})
			go func() {
				defer close(listenDone)
				if tc.kind == "stealth-ws" {
					_ = listener.serveWSListener(ln, 8)
				} else {
					_ = listener.serveListener(ln, 8)
				}
			}()
			t.Cleanup(func() {
				listener.shutdown()
				waitCarrierExit(t, "listener", listenDone)
			})

			target := ln.Addr().String()
			if tc.kind == "stealth-ws" {
				client := &http.Client{Timeout: time.Second}
				probe, err := client.Get("http://" + target + "/wrong")
				if err != nil {
					t.Fatal(err)
				}
				_ = probe.Body.Close()
				if !probe.Close || probe.StatusCode != http.StatusNotFound {
					t.Fatalf("plain HTTP probe: got status %d and Close %v", probe.StatusCode, probe.Close)
				}

				const oversizedMessage = (64 << 10) + 1
				// Send one frame so the WebSocket limit is checked before the handshake reads it.
				d := websocket.Dialer{HandshakeTimeout: time.Second, WriteBufferSize: oversizedMessage}
				ws, resp, err := d.Dial("ws://"+target+stealthWSPath(secret), nil)
				if ws != nil {
					_ = ws.Close()
				}
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
					t.Fatalf("legacy WebSocket path accepted: response %v, error %v", resp, err)
				}

				ws, _, err = d.Dial("ws://"+target+"/ws", nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ws.Close() })
				_ = ws.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
				if err := ws.WriteMessage(websocket.BinaryMessage, make([]byte, oversizedMessage)); err != nil {
					t.Fatal(err)
				}
				if _, _, err := ws.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseMessageTooBig) {
					t.Fatalf("oversized WebSocket message: got %v, want close code %d", err, websocket.CloseMessageTooBig)
				}
			}

			cfg.role, cfg.remoteIP = tc.dialRole, "127.0.0.1"
			cfg.streamIdentityPath = ""
			cfg.streamPin = strings.Repeat("00", 32)
			wrongPin, err := newRevCarrier(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(wrongPin.shutdown)
			if c, err := wrongPin.dialStream(target); err == nil {
				_ = c.Close()
				t.Fatal("carrier accepted the wrong pin")
			}

			cfg.streamPin, cfg.secret = pin, strings.Repeat("ab", 32)
			wrongToken, err := newRevCarrier(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(wrongToken.shutdown)
			c, err := wrongToken.dialStream(target)
			if tc.kind == "stealth-ws" {
				if err == nil {
					_ = c.Close()
					t.Fatal("WebSocket transport handshake accepted the wrong token")
				}
			} else {
				if err != nil {
					t.Fatalf("TCP transport handshake should succeed before token exchange: %v", err)
				}
				_, _, err = wrongToken.openStream(c)
				_ = c.Close()
			}
			if err == nil || listener.pickConn(0) != nil {
				t.Fatal("carrier admitted a stream with the wrong token")
			}

			cfg.secret = strings.ToUpper(secret)
			dialer, err := newRevCarrier(cfg)
			if err != nil {
				t.Fatal(err)
			}
			dialerDev := newChanDev()
			dialer.dev = dialerDev
			dialer.streams = 1
			dialDone := make(chan struct{})
			go func() { defer close(dialDone); _ = dialer.dialKharej() }()
			t.Cleanup(func() {
				dialer.shutdown()
				waitCarrierExit(t, "dialer", dialDone)
			})
			for _, r := range []*revCarrier{listener, dialer} {
				done := make(chan struct{})
				go func() { defer close(done); _ = r.deviceToStreams() }()
				t.Cleanup(func() {
					close(r.dev.(*chanDev).rd)
					waitCarrierExit(t, "device reader", done)
				})
			}

			deadline := time.Now().Add(5 * time.Second)
			for listener.pickConn(0) == nil || dialer.pickConn(0) == nil {
				if time.Now().After(deadline) {
					t.Fatal("mutually authenticated stream was not registered")
				}
				time.Sleep(time.Millisecond)
			}
			for _, flow := range []struct {
				src, dst *chanDev
				payload  string
			}{
				{dialerDev, listenerDev, "dialer to listener"},
				{listenerDev, dialerDev, "listener to dialer"},
			} {
				want := ipv4(17, [4]byte{10, 23, 0, 1}, [4]byte{10, 23, 0, 2}, []byte(flow.payload))
				flow.src.rd <- want
				select {
				case got := <-flow.dst.wr:
					if !bytes.Equal(got, want) {
						t.Fatalf("packet differs: got %x, want %x", got, want)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("missing packet for %s", flow.payload)
				}
			}
		})
	}
}

func waitCarrierExit(t *testing.T, worker string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Errorf("%s did not exit on cancellation", worker)
	}
}

func TestCarrierTokenKeyIsSpecificToSession(t *testing.T) {
	for _, kind := range []string{"stealth-tcp", "stealth-ws"} {
		t.Run(kind, func(t *testing.T) {
			testCarrierTokenKeyIsSpecificToSession(t, kind)
		})
	}
}

func testCarrierTokenKeyIsSpecificToSession(t *testing.T, kind string) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	identity := streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg := config{kind: kind, role: "kharej", secret: secret, streamTLS: true, streamIdentityPath: identity}
	listener, err := newRevCarrier(serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.shutdown)
	dialer, err := newRevCarrier(config{kind: kind, role: "iran", secret: secret, streamTLS: true, streamPin: pin})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dialer.shutdown)
	serverCfg.streamTLS = false
	legacy, err := newRevCarrier(serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(legacy.shutdown)
	_, legacyToken, err := legacy.handshakeCiphers(nil)
	if err != nil {
		t.Fatal(err)
	}

	const streamID = "a-test-stream-id"
	var firstProof []byte
	for range 2 {
		a, b := net.Pipe()
		type handshakeResult struct {
			conn net.Conn
			err  error
		}
		ready := make(chan handshakeResult, 1)
		go func() {
			conn, err := listener.secureStream(a, true)
			ready <- handshakeResult{conn, err}
		}()
		client, err := dialer.secureStream(b, false)
		server := <-ready
		if err != nil || server.err != nil {
			t.Fatalf("secure transport handshake failed: dialer %v, listener %v", err, server.err)
		}
		tokenTx, _, err := dialer.handshakeCiphers(client)
		_, tokenRx, serverErr := listener.handshakeCiphers(server.conn)
		_ = client.Close()
		_ = server.conn.Close()
		if err != nil || serverErr != nil {
			t.Fatalf("key derivation failed: dialer %v, listener %v", err, serverErr)
		}
		if firstProof != nil {
			if _, err := tokenRx.Open(nil, firstProof); err == nil {
				t.Fatal("different transport session accepted the token proof")
			}
		}
		proof := tokenTx.Seal(nil, []byte(streamID), 0)
		if got, err := tokenRx.Open(nil, proof); err != nil || string(got) != streamID {
			t.Fatalf("same-session token proof: got %q, error %v", got, err)
		}
		if _, err := legacyToken.Open(nil, proof); err == nil {
			t.Fatal("legacy handshake keys accepted the session-bound token proof")
		}
		firstProof = proof
	}
}

func TestCarrierWebSocketHandshakeHasNoInnerTLS(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	identity := streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	type firstMessage struct {
		typ  int
		data []byte
		err  error
	}
	message := make(chan firstMessage, 1)
	upgrader := websocket.Upgrader{}
	server := http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/ws" {
			http.NotFound(rw, req)
			return
		}
		conn, err := upgrader.Upgrade(rw, req, nil)
		if err != nil {
			message <- firstMessage{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		typ, data, err := conn.ReadMessage()
		message <- firstMessage{typ: typ, data: data, err: err}
	})}
	t.Cleanup(func() { _ = server.Close() })
	go func() { _ = server.Serve(ln) }()

	dialer, err := newRevCarrier(config{
		kind: "stealth-ws", role: "iran", secret: secret, remoteIP: "127.0.0.1",
		port: ln.Addr().(*net.TCPAddr).Port, streamTLS: true, streamPin: pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dialer.shutdown)
	if conn, err := dialer.dialStream(ln.Addr().String()); err == nil {
		_ = conn.Close()
		t.Fatal("connection succeeded without authenticating the server")
	}
	select {
	case first := <-message:
		if first.err != nil || first.typ != websocket.BinaryMessage || len(first.data) < 6 {
			t.Fatalf("first upgrade payload: type %d, size %d, error %v", first.typ, len(first.data), first.err)
		}
		recordSize := int(binary.BigEndian.Uint16(first.data[3:5]))
		if first.data[0] == 0x16 && first.data[1] == 0x03 && recordSize == len(first.data)-5 && first.data[5] == 1 {
			t.Fatal("first upgraded WebSocket message contains a TLS ClientHello")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first WebSocket message was not received")
	}
}

func TestCarrierWebSocketRejectsCorruptedHandshake(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	identity := streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := newRevCarrier(config{
		kind: "stealth-ws", role: "kharej", secret: secret, streamTLS: true, streamIdentityPath: identity,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.shutdown)
	dialer, err := newRevCarrier(config{
		kind: "stealth-ws", role: "iran", secret: secret, streamTLS: true, streamPin: pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dialer.shutdown)

	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		listener.serveConn(a, nil, nil)
	}()
	corrupted := &corruptHandshakeWrite{Conn: b}
	if conn, err := dialer.secureStream(corrupted, false); err == nil {
		_ = conn.Close()
		t.Fatal("corrupted WebSocket handshake succeeded")
	}
	waitCarrierExit(t, "rejected handshake", done)
	if !corrupted.wrote || listener.pickConn(0) != nil {
		t.Fatal("corrupted WebSocket handshake was not rejected before admission")
	}
}

type corruptHandshakeWrite struct {
	net.Conn
	wrote bool
}

func (c *corruptHandshakeWrite) Write(p []byte) (int, error) {
	if len(p) > 0 && !c.wrote {
		c.wrote = true
		p = bytes.Clone(p)
		p[len(p)-1] ^= 1
	}
	return c.Conn.Write(p)
}
