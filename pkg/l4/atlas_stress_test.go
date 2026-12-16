//go:build stress && linux

package l4

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

// A loopback relay impairs encrypted UDP packets in both directions. The
// independently relayed TCP fallback stays healthy. No host routing changes.
type atlasRelay struct {
	blocked     atomic.Bool
	dropped     atomic.Uint64
	passed      atomic.Uint64
	connections atomic.Uint64
}

func atlasImpair(t *testing.T, host string, port, loss, rtt int) (*atlasRelay, int) {
	t.Helper()
	r := new(atlasRelay)
	address := func(p int) string { return net.JoinHostPort(host, strconv.Itoa(p)) }
	front := freePort(t)
	ln, err := net.Listen("tcp", address(front))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host), Port: front})
	if err != nil {
		t.Fatal(err)
	}
	_ = sock.SetReadBuffer(4 << 20)
	t.Cleanup(func() { sock.Close() })
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			r.connections.Add(1)
			b, err := net.Dial("tcp", address(port))
			if err != nil {
				a.Close()
				return
			}
			pump := func(dst, src net.Conn) { io.Copy(dst, src); src.Close(); dst.Close() }
			go pump(a, b)
			go pump(b, a)
		}
	}()
	upstream := netip.MustParseAddrPort(address(port))
	type packet struct {
		addr    netip.AddrPort
		at      time.Time
		payload []byte
	}
	packets := make(chan packet, 4096)
	go func() {
		defer close(packets)
		random := rand.New(rand.NewPCG(uint64(port), uint64(rtt)))
		var client netip.AddrPort
		buf := make([]byte, 2048)
		for {
			n, from, err := sock.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			dest := upstream
			if from == upstream {
				dest = client
			} else {
				client = from
			}
			if r.blocked.Load() || random.IntN(100) < loss {
				r.dropped.Add(1)
				continue
			}
			packets <- packet{dest, time.Now().Add(time.Duration(rtt) * time.Millisecond / 2), bytes.Clone(buf[:n])}
		}
	}()
	go func() {
		for pkt := range packets {
			time.Sleep(time.Until(pkt.at))
			if r.blocked.Load() {
				r.dropped.Add(1)
				continue
			}
			if _, err := sock.WriteToUDPAddrPort(pkt.payload, pkt.addr); err == nil {
				r.passed.Add(1)
			}
		}
	}()
	return r, front
}

func atlasWait(t *testing.T, ready func() bool) {
	t.Helper()
	until := time.Now().Add(8 * time.Second)
	for !ready() {
		if time.Now().After(until) {
			t.Fatal("path did not reach expected state")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

const atlasTCP = 256
const atlasUDP = 64

// Keep the same application sockets throughout the wave. stressOpen compares
// the complete PROXY header against the socket tuple. Further bytes must be
// exactly the sent sequence, followed by EOF, even after path changes.
func atlasParallel(t *testing.T, n int, fn func(int) error) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(i); err != nil {
				errs <- fmt.Errorf("flow %d: %w", i, err)
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("%d failures, first: %v", len(errs), <-errs)
	}
}

func atlasWave(t *testing.T, host string, loss, rtt, cycles int) {
	// One echo socket receives all 64 bursts. Keep the fixture from losing
	// packets before it can echo them, independent of OS socket defaults.
	target := echoOn(t, host, 1<<20)
	ir, kh, port := stressFixtureTo(t, catalog.MethodAtlas, false, true, false, 1, target)
	kh.UDPBackendIPv6 = host == "::1"
	kh.RemoteIP = host
	relay, front := atlasImpair(t, host, ir.Port, loss, rtt)
	kh.Port = front
	a, b := new(Stats), new(Stats)
	stressPeer(t, ir, a)
	stressPeer(t, kh, b)
	path := func(want string) bool {
		x, _ := a.AtlasStatus()
		y, _ := b.AtlasStatus()
		return x == want && y == want
	}
	atlasWait(t, func() bool { return path("udp") })
	sa, sb := a.atlas.Load(), b.atlas.Load()
	initial := sa.Stats()
	users := make([]net.Conn, atlasTCP+atlasUDP)
	t.Cleanup(func() {
		for _, c := range users {
			if c != nil {
				c.Close()
			}
		}
	})
	atlasParallel(t, len(users), func(i int) error {
		var err error
		if i < atlasTCP {
			users[i], err = stressOpen(host, port)
		} else {
			users[i], err = net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
		}
		return err
	})
	downA, downB, upB, upA := a.Down.Load(), b.Down.Load(), b.Up.Load(), a.Up.Load()
	var sent, got atomic.Int64
	sendTCP := func(i, epoch, size int) error {
		c := users[i]
		c.SetDeadline(time.Now().Add(40 * time.Second))
		payload := bytes.Repeat([]byte{byte(i), byte(epoch), byte(size), 0x6a}, size/4)
		return stressPayload(c, payload, make([]byte, len(payload)))
	}
	rounds := 8
	if cycles > 0 {
		rounds = 2
	}
	sendUDP := func(i, epoch int) error {
		c := users[i]
		buf := make([]byte, 128)
		for j := range rounds {
			binary.BigEndian.PutUint32(buf, uint32(i))
			binary.BigEndian.PutUint32(buf[4:], uint32(epoch))
			binary.BigEndian.PutUint32(buf[8:], uint32(j))
			if _, err := c.Write(buf); err != nil {
				return err
			}
			sent.Add(1)
		}
		c.SetReadDeadline(time.Now().Add(time.Duration(rtt+350) * time.Millisecond))
		var seen uint64
		for count := 0; count < rounds; {
			n, err := c.Read(buf)
			if e, ok := err.(net.Error); ok && e.Timeout() {
				return nil
			}
			if err != nil {
				return err
			}
			if n != 128 || binary.BigEndian.Uint32(buf) != uint32(i) {
				return fmt.Errorf("misdirected datagram")
			}
			if binary.BigEndian.Uint32(buf[4:]) != uint32(epoch) {
				continue
			}
			id := binary.BigEndian.Uint32(buf[8:])
			if id >= uint32(rounds) || seen&(1<<id) != 0 {
				return fmt.Errorf("duplicate UDP sequence")
			}
			seen |= 1 << id
			count++
			got.Add(1)
		}
		return nil
	}
	// Send both a cold burst and a second burst once OPEN has been
	// acknowledged. Initial records may travel over the ordered channel.
	for epoch := 0; epoch <= 1; epoch++ {
		before := got.Load()
		atlasParallel(t, len(users), func(i int) error {
			if i < atlasTCP {
				return sendTCP(i, epoch, 1024)
			}
			return sendUDP(i, epoch)
		})
		delivered := got.Load() - before
		if delivered < int64(atlasUDP*rounds/2) {
			t.Errorf("UDP burst %d: %d of %d returned", epoch, delivered, atlasUDP*rounds)
		}
		if cycles != 0 {
			break
		}
	}
	// TCP counters publish only complete copy chunks, larger than these
	// bursts. These deltas count 128-byte datagrams before closing TCP.
	other, entry := sb.Stats(), sa.Stats()
	t.Logf("BURST ingress=%d toBackend=%d fromBackend=%d egress=%d dropped=%d expired=%d", (a.Down.Load()-downA)/128, (b.Down.Load()-downB)/128, (b.Up.Load()-upB)/128, (a.Up.Load()-upA)/128, entry.Dropped+other.Dropped, entry.Expired+other.Expired)
	if sa.Stats().UDPBytes <= initial.UDPBytes {
		t.Fatal("no payload on UDP primary")
	}
	switches := sa.Stats().Switches
	for epoch := 1; epoch <= cycles; epoch++ {
		start := time.Now()
		relay.blocked.Store(true)
		atlasParallel(t, atlasTCP, func(i int) error { return sendTCP(i, epoch*2-1, 128) })
		atlasWait(t, func() bool { return path("tcp") })
		atlasParallel(t, len(users), func(i int) error {
			if i < atlasTCP {
				return sendTCP(i, epoch*2, 128)
			}
			return sendUDP(i, epoch)
		})
		time.Sleep(time.Until(start.Add(500 * time.Millisecond)))
		relay.blocked.Store(false)
		atlasWait(t, func() bool { return path("udp") })
	}
	atlasParallel(t, atlasTCP, func(i int) error {
		if err := sendTCP(i, 201, 128); err != nil {
			return err
		}
		c := users[i].(*net.TCPConn)
		if err := c.CloseWrite(); err != nil {
			return err
		}
		if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			return fmt.Errorf("extra bytes or unexpected termination: %d %v", n, err)
		}
		return nil
	})
	atlasWait(t, func() bool {
		x, y := sa.Stats(), sb.Stats()
		return x.UnackedBytes+y.UnackedBytes+x.BufferBytes+y.BufferBytes+x.UDPQueuedBytes+y.UDPQueuedBytes == 0
	})
	end := sa.Stats()
	peak := max(end.BufferPeak, sb.Stats().BufferPeak)
	if peak == 0 || peak > end.BufferLimit {
		t.Fatalf("invalid buffer peak: %d / %d", peak, end.BufferLimit)
	}
	if cycles > 0 && got.Load() != sent.Load() {
		t.Errorf("standby UDP delivery: %d/%d", got.Load(), sent.Load())
	}
	if relay.connections.Load() != 1 || sa != a.atlas.Load() || sb != b.atlas.Load() || end.Switches-switches < uint64(2*cycles) {
		t.Fatal("session changed or missing switch")
	}
	t.Logf("ATLAS %s loss=%d rtt=%d TCP=%d UDP=%d/%d switches=%d repairs=%d wire=%d/%d unacked=%d peak=%d", host, loss, rtt, atlasTCP, got.Load(), sent.Load(), end.Switches-switches, end.Retransmits+sb.Stats().Retransmits, relay.passed.Load(), relay.dropped.Load(), end.UnackedBytes, peak)
}

func TestStressAtlas(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		family := "ipv4"
		if host == "::1" {
			family = "ipv6"
		}
		run := func(name string, loss, rtt, cycles int) {
			t.Run(family+"/"+name, func(t *testing.T) {
				runtime.GC()
				before := stressSnapshot(t)
				t.Run("load", func(t *testing.T) { atlasWave(t, host, loss, rtt, cycles) })
				var after stressResources
				for range 40 {
					time.Sleep(100 * time.Millisecond)
					runtime.GC()
					after = stressSnapshot(t)
					if after.goroutines <= before.goroutines && after.fds <= before.fds {
						break
					}
				}
				t.Logf("RESOURCES %s %s g=%d/%d fd=%d/%d heap=%d/%d", family, name, before.goroutines, after.goroutines, before.fds, after.fds, before.heap, after.heap)
				if after.goroutines > before.goroutines || after.fds > before.fds || after.heap > before.heap+(16<<20) {
					t.Error("resources did not recover")
				}
			})
		}
		for _, loss := range []int{1, 5, 10} {
			for _, rtt := range []int{40, 120, 250} {
				run(fmt.Sprintf("loss%d-rtt%d", loss, rtt), loss, rtt, 0)
			}
		}
		run("failover", 0, 0, 50)
	}
}
