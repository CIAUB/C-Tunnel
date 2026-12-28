package faketcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestHeaderWireFormatAndChecksum(t *testing.T) {
	synOpts := buildSynOptions(123456, 654321)
	if len(synOpts) != synOptLen || synOptLen%4 != 0 {
		t.Fatalf("unexpected SYN option length %d", len(synOpts))
	}
	pkt := make([]byte, baseHeaderLen+synOptLen+10)
	hdr := Header{
		SrcPort: 45123,
		DstPort: 443,
		SeqNum:  0x11223344,
		AckNum:  0x55667788,
		Flags:   FlagSYN | FlagACK,
		Window:  64240,
		Options: synOpts[:],
	}
	hlen, err := EncodeHeader(pkt, hdr)
	if err != nil || hlen != 40 {
		t.Fatalf("EncodeHeader: hlen=%d err=%v", hlen, err)
	}
	copy(pkt[hlen:], []byte("helloworld"))
	finalizePacket(pkt)

	parsed, body, err := ParseHeader(pkt)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if parsed.SrcPort != hdr.SrcPort || parsed.DstPort != hdr.DstPort ||
		parsed.SeqNum != hdr.SeqNum || parsed.AckNum != hdr.AckNum ||
		parsed.Flags != hdr.Flags || parsed.Window != hdr.Window || parsed.DataOff != 10 {
		t.Fatalf("parsed header mismatch: %+v", parsed)
	}
	if string(body) != "helloworld" {
		t.Fatalf("body mismatch: %q", body)
	}
	if headerTSVal(parsed.Options) != 123456 {
		t.Fatalf("TSval mismatch: %d", headerTSVal(parsed.Options))
	}

	// Single-bit flip must fail checksum verification.
	pkt[len(pkt)-1] ^= 0x01
	if _, _, err := ParseHeader(pkt); !errors.Is(err, ErrBadChecksum) {
		t.Fatalf("expected ErrBadChecksum, got %v", err)
	}
}

func TestReplayWindow(t *testing.T) {
	var rw replayWindow
	if rw.accept(0) {
		t.Fatal("seq 0 must be rejected")
	}
	if !rw.accept(10) || rw.accept(10) {
		t.Fatal("duplicate seq accepted")
	}
	if !rw.accept(5) || rw.accept(5) {
		t.Fatal("out-of-order seq rejected or duplicate accepted")
	}
	if !rw.accept(100) || rw.accept(10) {
		t.Fatal("old seq outside window accepted")
	}
	if !rw.accept(100 - replayWindowBits + 1) {
		t.Fatal("seq at window edge rejected")
	}
	if rw.accept(100 - replayWindowBits) {
		t.Fatal("seq just past window edge accepted")
	}
}

func TestHandshakeWrongTokenAndSilentDrop(t *testing.T) {
	ln, err := Listen("127.0.0.1:0", testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Unauthenticated garbage must receive zero reply (no amplification/oracle).
	gc, err := net.Dial("udp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer gc.Close()
	_, _ = gc.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = gc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var tmp [64]byte
	if n, err := gc.Read(tmp[:]); err == nil && n > 0 {
		t.Fatalf("server replied %d bytes to unauthenticated probe", n)
	}

	// Wrong token must fail handshake cleanly with timeout error (server drops silently).
	wrong := strings.Repeat("f", 64)
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if sess, err := DialContext(ctx, ln.Addr().String(), wrong, &Options{RetryInterval: 80 * time.Millisecond}); err == nil {
		_ = sess.Close()
		t.Fatal("wrong token accepted")
	} else if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout on wrong token, got %v", err)
	}
	if ln.SessionCount() != 0 {
		t.Fatalf("expected 0 active sessions, got %d", ln.SessionCount())
	}
}

func TestBidirectionalStreamIPv4AndIPv6(t *testing.T) {
	for _, bind := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(bind, func(t *testing.T) {
			ln, err := ListenStream(bind, testToken, &Options{
				Padding:           16,
				KeepAliveInterval: 200 * time.Millisecond,
				IdleTimeout:       2 * time.Second,
			}, StreamConfig{})
			if err != nil {
				if strings.Contains(bind, "::1") {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer ln.Close()

			srvErr := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				defer c.Close()
				_, err = io.Copy(c, c)
				srvErr <- err
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := DialStream(ctx, ln.Addr().String(), testToken, &Options{
				Padding:           16,
				KeepAliveInterval: 200 * time.Millisecond,
				IdleTimeout:       2 * time.Second,
			}, StreamConfig{})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			payload := make([]byte, 256<<10)
			_, _ = rand.Read(payload)

			var wg sync.WaitGroup
			wg.Add(1)
			var wErr error
			go func() {
				defer wg.Done()
				_, wErr = c.Write(payload)
			}()
			got := make([]byte, len(payload))
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			wg.Wait()
			if wErr != nil {
				t.Fatalf("Write: %v", wErr)
			}
			if !bytes.Equal(payload, got) {
				t.Fatal("echoed stream payload corrupted")
			}
			_ = c.Close()
			select {
			case <-srvErr:
			case <-time.After(3 * time.Second):
				t.Fatal("server echo handler did not exit after client FIN")
			}
		})
	}
}

func TestKeepAliveIdleAndReconnect(t *testing.T) {
	opts := &Options{
		KeepAliveInterval: 100 * time.Millisecond,
		IdleTimeout:       450 * time.Millisecond,
		RetryInterval:     50 * time.Millisecond,
	}
	ln, err := Listen("127.0.0.1:0", testToken, opts)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()

	acceptDone := make(chan *Session, 2)
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			acceptDone <- s
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c1, err := DialContext(ctx, addr, testToken, opts)
	if err != nil {
		t.Fatal(err)
	}
	s1 := <-acceptDone

	// Stay idle longer than IdleTimeout; keepalives must keep the session alive.
	time.Sleep(650 * time.Millisecond)
	select {
	case <-c1.Closed():
		t.Fatal("client closed despite keepalives")
	case <-s1.Closed():
		t.Fatal("server closed despite keepalives")
	default:
	}

	// Send RST from server -> client must close promptly.
	_ = s1.Reset()
	select {
	case <-c1.Closed():
	case <-time.After(time.Second):
		t.Fatal("client did not close after server RST")
	}
	_ = c1.Close()

	// Reconnect after peer listener restart on same address.
	_ = ln.Close()
	ln2, err := Listen(addr, testToken, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	accepted2 := make(chan *Session, 1)
	go func() {
		if s, err := ln2.Accept(); err == nil {
			accepted2 <- s
		}
	}()
	c2, err := DialContext(ctx, addr, testToken, opts)
	if err != nil {
		t.Fatalf("reconnect failed: %v", err)
	}
	defer c2.Close()
	s2 := <-accepted2
	defer s2.Close()
	if c2.ID() == c1.ID() {
		t.Fatal("reconnected session reused old session ID")
	}
	msg := []byte("after-restart")
	if _, err := c2.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = s2.SetReadDeadline(time.Now().Add(time.Second))
	n, err := s2.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("post-restart read: n=%d err=%v", n, err)
	}
}

func TestReplaySYNRejected(t *testing.T) {
	// Proxy capturing the first SYN packet so we can replay it directly.
	ln, err := Listen("127.0.0.1:0", testToken, &Options{RetryInterval: 80 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	realAddr, _ := net.ResolveUDPAddr("udp4", ln.Addr().String())

	proxy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	var (
		mu       sync.Mutex
		savedSYN []byte
		clientUA *net.UDPAddr
	)
	stopProxy := make(chan struct{})
	go func() {
		buf := make([]byte, maxPacketBytes)
		for {
			select {
			case <-stopProxy:
				return
			default:
			}
			_ = proxy.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, from, err := proxy.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			if from.Port == realAddr.Port {
				mu.Lock()
				dst := clientUA
				mu.Unlock()
				if dst != nil {
					_, _ = proxy.WriteToUDP(buf[:n], dst)
				}
			} else {
				mu.Lock()
				clientUA = from
				if len(savedSYN) == 0 {
					savedSYN = append([]byte(nil), buf[:n]...)
				}
				mu.Unlock()
				_, _ = proxy.WriteToUDP(buf[:n], realAddr)
			}
		}
	}()
	defer close(stopProxy)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := DialContext(ctx, proxy.LocalAddr().String(), testToken, &Options{RetryInterval: 80 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_ = s.Close()

	// Replay the captured SYN directly to the listener — must receive NO SYN-ACK.
	attacker, err := net.Dial("udp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	mu.Lock()
	syn := savedSYN
	mu.Unlock()
	if len(syn) == 0 {
		t.Fatal("failed to capture SYN")
	}
	_, _ = attacker.Write(syn)
	_ = attacker.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var resp [64]byte
	if n, err := attacker.Read(resp[:]); err == nil && n > 0 {
		t.Fatalf("listener answered replayed SYN with %d bytes", n)
	}
	// Put a timestamp header check: verify captured packet really had FlagSYN.
	hdr, _, err := ParseHeader(syn)
	if err != nil || hdr.Flags != FlagSYN {
		t.Fatalf("captured packet not valid SYN: hdr=%+v err=%v", hdr, err)
	}
	_ = binary.BigEndian.Uint32(syn[4:8])
}

func TestNoGoroutineLeakOnChurn(t *testing.T) {
	opts := &Options{
		KeepAliveInterval: 500 * time.Millisecond,
		IdleTimeout:       2 * time.Second,
		RetryInterval:     50 * time.Millisecond,
	}
	ln, err := Listen("127.0.0.1:0", testToken, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			go func(s *Session) {
				defer s.Close()
				buf := make([]byte, 2048)
				_ = s.SetReadDeadline(time.Now().Add(time.Second))
				if n, err := s.Read(buf); err == nil {
					_, _ = s.Write(buf[:n])
				}
			}(s)
		}
	}()

	// Warm up one cycle and measure baseline.
	for i := 0; i < 3; i++ {
		c, err := DialContext(context.Background(), ln.Addr().String(), testToken, opts)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	base := runtime.NumGoroutine()

	for i := 0; i < 25; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := DialContext(ctx, ln.Addr().String(), testToken, opts)
		cancel()
		if err != nil {
			t.Fatalf("iter %d dial: %v", i, err)
		}
		msg := []byte("churn-ping")
		if _, err := c.Write(msg); err != nil {
			_ = c.Close()
			t.Fatalf("iter %d write: %v", i, err)
		}
		buf := make([]byte, 64)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, err := c.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			_ = c.Close()
			t.Fatalf("iter %d read: n=%d err=%v", i, n, err)
		}
		_ = c.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if ln.SessionCount() == 0 && runtime.NumGoroutine() <= base+2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("goroutine/session leak: base=%d now=%d sessions=%d", base, runtime.NumGoroutine(), ln.SessionCount())
}
