package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/hostip"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/tunnel"
)

func pathTestPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func loadPathEnd(t *testing.T, active catalog.TunnelConfig) l4.Config {
	t.Helper()
	dir := t.TempDir()
	env := filepath.Join(dir, "path.env")
	if err := os.WriteFile(env, []byte(tunnel.Env(active)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(env)
	if err != nil {
		t.Fatal(err)
	}
	end, err := l4Config(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	end.PeerPinPath = filepath.Join(dir, "peerpin")
	end.Pool, end.Conns = 1, 1
	return end
}

func startPathEnd(t *testing.T, end l4.Config, stats *l4.Stats) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	end.Logf = t.Logf
	go func() { done <- l4.Run(ctx, end, stats) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("stopping %s: %v", end.Role, err)
			}
		case <-time.After(6 * time.Second):
			t.Errorf("%s did not stop", end.Role)
		}
	})
	t.Cleanup(stop)
	return stop
}

func checkPathForward(t *testing.T, backend *net.TCPListener, port int, payload string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	// Client and public destination deliberately differ from all four carrier IPs.
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.91")}, Deadline: deadline}
	user, err := dialer.Dial("tcp4", net.JoinHostPort("127.0.0.92", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	user.SetDeadline(deadline)
	if _, err := io.WriteString(user, payload); err != nil {
		t.Fatal(err)
	}
	backend.SetDeadline(deadline)
	conn, err := backend.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	want := []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c")
	want = append(want, net.ParseIP("127.0.0.91").To4()...)
	want = append(want, net.ParseIP("127.0.0.92").To4()...)
	want = binary.BigEndian.AppendUint16(want, uint16(user.LocalAddr().(*net.TCPAddr).Port))
	want = binary.BigEndian.AppendUint16(want, uint16(port))
	want = append(want, payload...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("backend header and payload: %x, want %x (%v)", got, want, err)
	}
	if _, err := conn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(user, got[:2]); err != nil || string(got[:2]) != "ok" {
		t.Fatalf("reply: %q, %v", got[:2], err)
	}
}

func TestRealClientIPAfterPathAndMethodSwitch(t *testing.T) {
	backend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	forward, carrier := pathTestPort(t), pathTestPort(t)
	for carrier == forward || carrier == backend.Addr().(*net.TCPAddr).Port {
		carrier = pathTestPort(t)
	}
	primary := catalog.TunnelConfig{
		Name: "ir-path", Role: "iran", Method: "tcpmux", BackupMethod: "udpmux",
		LocalIP: "127.0.0.11", LocalAlternates: []string{"127.0.0.21"},
		RemoteIP: "127.0.0.12", RemoteAlternates: []string{"127.0.0.22"},
		Port: carrier, BackupPort: carrier, SendRealClientIP: true,
		Ports: []string{fmt.Sprintf("%d=%d", forward, backend.Addr().(*net.TCPAddr).Port)},
	}
	for _, direct := range []bool{false, true} {
		primary.DirectL4 = direct
		if err := tunnel.Normalize(&primary, nil); err != nil {
			t.Fatal(err)
		}
		for _, stage := range []struct {
			name   string
			path   int
			backup bool
		}{
			{"primary", 0, false}, {"ip-switch", 1, false}, {"method-switch", 1, true}, {"recovery", 0, false},
		} {
			t.Run(fmt.Sprintf("direct=%t/%s", direct, stage.name), func(t *testing.T) {
				active, err := tunnel.ConfigForSelection(primary, tunnel.Selection{Path: stage.path, Backup: stage.backup})
				if err != nil {
					t.Fatal(err)
				}
				peer := catalog.PeerConfig(active)
				peer.Ports = nil
				iran, kharej := loadPathEnd(t, active), loadPathEnd(t, peer)
				listener, dialer := iran, kharej
				if direct {
					listener, dialer = kharej, iran
				}
				// Reserve the same carrier port on an unrelated address. A wildcard
				// listener cannot pass this test, even when the dialer used the right IP.
				other := net.JoinHostPort("127.0.0.1", strconv.Itoa(carrier))
				if stage.backup {
					l, err := net.ListenPacket("udp4", other)
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
				} else {
					l, err := net.Listen("tcp4", other)
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
				}
				local, remote := primary.PathIPs(stage.path)
				if direct {
					local, remote = remote, local
				}
				if listener.Path.Local.String() != local || dialer.RemoteIP != local {
					t.Fatalf("wrong carrier destination: listener %s, dialer targets %s, want %s", listener.Path.Local, dialer.RemoteIP, local)
				}
				stats := new(l4.Stats)
				startPathEnd(t, listener, stats)
				for attempt := 0; attempt < 2; attempt++ {
					if attempt == 1 && stage.name != "method-switch" {
						break
					}
					dialStats := new(l4.Stats)
					stopDialer := startPathEnd(t, dialer, dialStats)
					until := time.Now().Add(8 * time.Second)
					for dialStats.Links.Load() == 0 || stats.Links.Load() == 0 || stats.GetPeerIP() != remote {
						if time.Now().After(until) {
							t.Fatalf("listener %s observed peer %q, want %s", local, stats.GetPeerIP(), remote)
						}
						time.Sleep(10 * time.Millisecond)
					}
					checkPathForward(t, backend, forward, fmt.Sprintf("%s-%d", stage.name, attempt))
					stopDialer()
				}
			})
		}
	}
}

func TestMultiIPLayer3CarrierAddresses(t *testing.T) {
	const local, remote = "127.0.0.51", "127.0.0.52"
	path, err := hostip.ParsePath(local, remote)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{path: path, localIP: local, remoteIP: remote, kind: "game-udp"}
	udp := udpTunnel{cfg: cfg}
	closeUDP, err := udp.openCarriers(true)
	if err != nil {
		t.Fatal(err)
	}
	defer closeUDP()
	if got := udp.conn.LocalAddr().(*net.UDPAddr).IP.String(); got != local {
		t.Fatalf("UDP carrier bound %s, want %s", got, local)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(remote)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg.kind = "gre"
	carrier := revCarrier{cfg: cfg, ctx: context.Background()}
	out, err := carrier.dialStream(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	listener.SetDeadline(time.Now().Add(time.Second))
	in, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if got := in.RemoteAddr().(*net.TCPAddr).IP.String(); got != local {
		t.Fatalf("TCP carrier source %s, want %s", got, local)
	}
}
