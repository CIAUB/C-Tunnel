package tunnel

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestPeerStatusNeedsAReplyOnTheTunnel(t *testing.T) {
	tc := catalog.TunnelConfig{Name: "example", Method: "gre", TunRemote4: "10.10.0.2"}
	oldRun := Run
	t.Cleanup(func() { Run = oldRun })
	online := false
	Run = func(cmd string, args ...string) (string, error) {
		if cmd != "ping" || !strings.Contains(strings.Join(args, " "), "-I ct-example") {
			t.Fatalf("probe not bound to the tunnel: %s %v", cmd, args)
		}
		if !online {
			return "100% packet loss", errors.New("no replies")
		}
		return "0% packet loss", nil
	}
	local := Status{Service: "active", LinkUp: true}
	if VerifiedPeer(tc, local) {
		t.Fatal("reported an offline peer connected while interface is up")
	}
	online = true
	if !VerifiedPeer(tc, local) {
		t.Fatal("peer replied on tunnel")
	}
	local.Service = "failed"
	if VerifiedPeer(tc, local) {
		t.Fatal("verified a stopped service")
	}
}

func TestPeerStatusIgnoresStaleEngineCounters(t *testing.T) {
	old := L4Dir
	L4Dir = t.TempDir()
	t.Cleanup(func() { L4Dir = old })
	tc := catalog.TunnelConfig{Name: "test", Method: "tcp"}
	dir := filepath.Join(L4Dir, Dev(tc.Name))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "links"), []byte("3"), 0600); err != nil {
		t.Fatal(err)
	}
	st := Status{Service: "active", LinkUp: true}
	if VerifiedPeer(tc, st) {
		t.Fatal("stale counter was accepted as peer evidence")
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "probe.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer c.Close()
			c.Write([]byte("{\"peer_verified\":true}\n"))
		}
	}()
	if !VerifiedPeer(tc, st) {
		t.Fatal("live engine confirmation ignored")
	}
}

// Every displayed method uses evidence from the inner device or the engine,
// regardless of the underlay, which end dials, and the carrier direction.
func TestCatalogPeerEvidence(t *testing.T) {
	oldRun, oldDir := Run, L4Dir
	dir, err := os.MkdirTemp("", "ct-peer-")
	if err != nil {
		t.Fatal(err)
	}
	L4Dir = dir
	t.Cleanup(func() { Run, L4Dir = oldRun, oldDir; os.RemoveAll(dir) })
	engineDir := filepath.Join(dir, Dev("fixture"))
	if err := os.Mkdir(engineDir, 0700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(engineDir, "probe.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var online atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "{\"peer_verified\":%t}\n", online.Load())
			c.Close()
		}
	}()
	for _, method := range catalog.Methods {
		tc := catalog.TunnelConfig{Name: "fixture", Method: method.Name, Token: strings.Repeat("1", 64), Profile: "eco"}
		tc.LocalIP, tc.RemoteIP = "192.0.2.1", "192.0.2.2"
		if method.IPv6Underlay {
			tc.LocalIP, tc.RemoteIP = "2001:db8::1", "2001:db8::2"
		}
		tc.Reverse = method.Name == catalog.MethodAtlas
		variants := map[string]catalog.TunnelConfig{"default": tc}
		if method.SupportsFRP || ((method.Crypt() || method.Name == "wireguard") && !method.L4() && !method.IPv6Underlay) {
			reverse := tc
			reverse.Reverse = true
			variants["reverse"] = reverse
		}
		if method.SupportsFRP {
			carrier := tc
			carrier.Profile = "turbo"
			variants["carrier"] = carrier
		}
		if method.SupportsFOU {
			fou := tc
			fou.Port = 24081
			variants["fou"] = fou
		}
		if method.L4() && method.Name != catalog.MethodAtlas {
			direct := tc
			direct.DirectL4 = true
			variants["direct"] = direct
		}
		if method.SupportsNoInterface() {
			for label, v := range maps.Clone(variants) {
				v.NoInterface = true
				variants[label+"-no-iface"] = v
			}
		}
		for label, variant := range variants {
			for _, role := range []string{"iran", "kharej"} {
				v := variant
				v.Role = role
				if role == "kharej" {
					v.LocalIP, v.RemoteIP = v.RemoteIP, v.LocalIP
				}
				t.Run(method.Name+"/"+label+"/"+role, func(t *testing.T) {
					if err := Normalize(&v, nil); err != nil {
						t.Fatal(err)
					}
					family, target := "-4", v.TunRemote4
					if method.Name == "sit" || method.Name == "ip6ip6" {
						family, target = "-6", v.CarrierRemote6
					}
					Run = func(cmd string, args ...string) (string, error) {
						bind := Dev(v.Name)
						if v.Lanes > 1 && (v.Method == "ecmp-lanes" || v.Method == "xgre" || v.Method == "gre" || v.Method == "ip6gre") {
							bind = v.TunLocal4
							if cmd == "ip" && slices.Equal(args, []string{"-j", "-4", "route", "get", target, "from", bind}) {
								return fmt.Sprintf(`[{"dst":%q,"from":%q,"dev":%q}]`, target, bind, Dev(v.Name)+".1"), nil
							}
						}
						if v.InterfaceLess() || cmd != "ping" || !slices.Equal(args, []string{family, "-n", "-I", bind, "-c", "1", "-w", "1", target}) {
							t.Fatalf("unexpected probe: %s %q", cmd, args)
						}
						if !online.Load() {
							return "", errors.New("no reply")
						}
						return "", nil
					}
					for _, ok := range []bool{false, true} {
						online.Store(ok)
						if got := VerifiedPeer(v, Status{Service: "active", LinkUp: true}); got != ok {
							t.Fatalf("verified=%t want %t", got, ok)
						}
					}
				})
			}
		}
	}
}

func TestECMPVerificationRejectsWrongRoute(t *testing.T) {
	original := Run
	t.Cleanup(func() { Run = original })
	tc := catalog.TunnelConfig{Name: "iran", Method: "xgre", Reverse: true, Lanes: 4, TunLocal4: "10.77.1.1", TunRemote4: "10.77.1.2"}
	for _, c := range []struct {
		first, last string
		echo, up    bool
	}{
		{"ct-iran", "ct-iran.3", true, true},
		{"eth0", "", false, false},
		{"ct-iran.4", "", false, false},
		{"ct-iran.01", "", false, false},
		{"ct-iran.other", "", false, false},
		{"ct-iran", "ct-other", true, false},
	} {
		t.Run(c.first+"-"+c.last, func(t *testing.T) {
			routes, pings := 0, 0
			Run = func(cmd string, args ...string) (string, error) {
				switch cmd {
				case "ip":
					dev := c.first
					if routes > 0 {
						dev = c.last
					}
					routes++
					return fmt.Sprintf(`[{"dst":"10.77.1.2","from":"10.77.1.1","dev":%q}]`, dev), nil
				case "ping":
					pings++
					if !slices.Equal(args, []string{"-4", "-n", "-I", tc.TunLocal4, "-c", "1", "-w", "1", tc.TunRemote4}) {
						t.Fatalf("wrong ping: %q", args)
					}
					return "", nil
				}
				t.Fatalf("unexpected command %s", cmd)
				return "", nil
			}
			if got := VerifiedPeer(tc, Status{Service: "active", LinkUp: true}); got != c.up || (pings == 1) != c.echo {
				t.Fatalf("verified=%t pings=%d", got, pings)
			}
		})
	}
}

func TestFailoverRejectsUnrelatedECMPRoute(t *testing.T) {
	save := Run
	t.Cleanup(func() { Run = save })
	tc := catalog.TunnelConfig{Name: "iran", Method: "xgre", TunLocal4: "10.77.1.1", TunRemote4: "10.77.1.2", Lanes: 4}
	Run = func(cmd string, args ...string) (string, error) {
		if cmd != "ip" {
			t.Fatalf("probe sent through unrelated interface: %s %v", cmd, args)
		}
		return `[{"dst":"10.77.1.2","from":"10.77.1.1","dev":"eth0"}]`, nil
	}
	if r := measurePeerPath(tc); r.OK || r.LossPct != 100 {
		t.Fatal(r)
	}
}

func TestFailoverUsesInnerIPv6ForIPv6OnlyTunnel(t *testing.T) {
	save := Run
	t.Cleanup(func() { Run = save })
	tc := catalog.TunnelConfig{Name: "iran", Method: "ip6ip6", TunRemote4: "10.77.1.2", CarrierRemote6: "fd77:1::2"}
	Run = func(cmd string, args ...string) (string, error) {
		if cmd != "ping" || !slices.Equal(args, []string{"-6", "-n", "-I", Dev(tc.Name), "-c", "3", "-i", "0.2", "-w", "2", "-q", tc.CarrierRemote6}) {
			t.Fatalf("wrong measurement: %s %v", cmd, args)
		}
		return "3 packets transmitted, 3 received, 0% packet loss", nil
	}
	if r := measurePeerPath(tc); !r.OK {
		t.Fatal(r)
	}
}
