package l4

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

func TestFakeTCPTunnelTCPUDPAndReconnect(t *testing.T) {
	// TCP echo backend.
	tcpBack, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpBack.Close()
	go func() {
		for {
			c, err := tcpBack.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	tcpTarget := tcpBack.Addr().(*net.TCPAddr).Port

	// UDP echo backend on a separate ephemeral port.
	udpBack, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpBack.Close()
	go func() {
		var buf [2048]byte
		for {
			n, from, err := udpBack.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = udpBack.WriteToUDP(buf[:n], from)
		}
	}()
	udpTarget := udpBack.LocalAddr().(*net.UDPAddr).Port

	// Reserve free tunnel port + forward ports.
	tmpTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fwdTCP := tmpTCP.Addr().(*net.TCPAddr).Port
	tmpTCP.Close()
	tmpUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	fwdUDP := tmpUDP.LocalAddr().(*net.UDPAddr).Port
	tmpUDP.Close()
	tmpTun, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tunPort := tmpTun.LocalAddr().(*net.UDPAddr).Port
	tmpTun.Close()

	base := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	token := catalog.GenerateToken()
	ready := make(chan struct{})
	irStats := &Stats{}
	irDone := make(chan error, 1)
	go func() {
		irDone <- Run(ctx, Config{
			Role:      "iran",
			Transport: catalog.MethodFakeTCP,
			Port:      tunPort,
			Token:     token,
			Profile:   catalog.ProfileEco,
			Padding:   16,
			Forwards: []Forward{
				{Listen: fwdTCP, Target: tcpTarget},
				{Listen: fwdUDP, Target: udpTarget},
			},
			OnReady: func() { close(ready) },
		}, irStats)
	}()
	<-ready

	startKharej := func() (context.CancelFunc, chan error, *Stats) {
		kctx, kcancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		kstats := &Stats{}
		go func() {
			done <- Run(kctx, Config{
				Role:      "kharej",
				Transport: catalog.MethodFakeTCP,
				RemoteIP:  "127.0.0.1",
				Port:      tunPort,
				Token:     token,
				Profile:   catalog.ProfileEco,
				Padding:   16,
			}, kstats)
		}()
		return kcancel, done, kstats
	}

	kcancel1, kdone1, kstats1 := startKharej()
	waitLinks := func(st *Stats, want int64) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if st.Links.Load() >= want {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("links=%d want>=%d", st.Links.Load(), want)
	}
	waitZeroLinks := func(st *Stats) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if st.Links.Load() == 0 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("links=%d want=0 after disconnect", st.Links.Load())
	}
	waitLinks(irStats, 1)
	waitLinks(kstats1, 1)

	verifyData := func() {
		t.Helper()
		// TCP round-trip (64 KiB random payload).
		tc, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", intToStr(fwdTCP)), 2*time.Second)
		if err != nil {
			t.Fatalf("dial forwarded tcp: %v", err)
		}
		defer tc.Close()
		msg := make([]byte, 64<<10)
		_, _ = rand.Read(msg)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		go func() { _, _ = tc.Write(msg) }()
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(tc, got); err != nil || !bytes.Equal(msg, got) {
			t.Fatalf("TCP echo failed: err=%v equal=%v", err, bytes.Equal(msg, got))
		}

		// UDP datagram round-trip.
		uc, err := net.DialTimeout("udp4", net.JoinHostPort("127.0.0.1", intToStr(fwdUDP)), 2*time.Second)
		if err != nil {
			t.Fatalf("dial forwarded udp: %v", err)
		}
		defer uc.Close()
		dgram := make([]byte, 512)
		_, _ = rand.Read(dgram)
		_ = uc.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := uc.Write(dgram); err != nil {
			t.Fatalf("udp write: %v", err)
		}
		reply := make([]byte, 1024)
		n, err := uc.Read(reply)
		if err != nil || !bytes.Equal(reply[:n], dgram) {
			t.Fatalf("UDP echo failed: n=%d err=%v", n, err)
		}
	}

	verifyData()

	// Drop and restart Kharej peer -> must tear down cleanly, reconnect, and carry traffic again.
	kcancel1()
	<-kdone1
	waitZeroLinks(irStats)
	kcancel2, kdone2, kstats2 := startKharej()
	waitLinks(irStats, 1)
	waitLinks(kstats2, 1)
	verifyData()

	kcancel2()
	cancel()
	<-kdone2
	<-irDone

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= base+4 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after faketcp tunnel shutdown: base=%d now=%d", base, runtime.NumGoroutine())
}

func intToStr(n int) string {
	var b [12]byte
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
