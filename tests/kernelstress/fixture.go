//go:build stress && linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/streamtls"
	"ctunnel/pkg/tunnel"
)

func prepare(directory string) {
	family := os.Getenv("CT_MATRIX_UNDERLAY")
	ipv6Only := family == "6"
	for _, m := range catalog.Methods {
		if m.L4() || (family == "4" && m.IPv6Underlay) {
			continue
		}
		modes := []string{"direct"}
		if m.SupportsFRP {
			modes = append(modes, "carrier", "reverse")
		} else if (m.Crypt() || m.Name == "wireguard") && !m.IPv6Underlay {
			modes = append(modes, "reverse")
		}
		if m.SupportsFOU {
			modes = append(modes, "fou")
		}
		baseModes := append([]string(nil), modes...)
		for _, mode := range baseModes {
			cfg := catalog.TunnelConfig{Method: m.Name, Reverse: mode == "reverse", Carrier: mode == "carrier"}
			if cfg.SupportsStreamTLS() {
				modes = append(modes, mode+"-tls")
			}
			if cfg.SupportsAdaptiveFEC() {
				modes = append(modes, mode+"-adaptive")
			}
			if m.Name == "faketcp" {
				modes = append(modes, mode+"-handshake")
			}
		}
		for _, variant := range modes {
			mode, option, _ := strings.Cut(variant, "-")
			ipv6Carrier := m.SupportsFRP && (mode == "carrier" || mode == "reverse")
			if ipv6Only && !m.SupportsIPv6Endpoint() && !ipv6Carrier {
				continue
			}
			row := m.Name + "_" + variant
			listener := "kharej"
			if mode == "reverse" {
				listener = "iran"
			}
			pin := ""
			if option == "tls" {
				var err error
				pin, err = streamtls.EnsureIdentity(streamtls.IdentityPath(filepath.Join(directory, row, listener)))
				if err != nil {
					panic(err)
				}
			}
			a, b := "192.0.2.1", "192.0.2.2"
			if m.IPv6Underlay || ipv6Only {
				a, b = "2001:db8::1", "2001:db8::2"
			}
			for i, role := range []string{"iran", "kharej"} {
				tc := catalog.TunnelConfig{
					Name: role, Role: role, Index: 1, Method: m.Name,
					LocalIP: a, RemoteIP: b, Token: strings.Repeat("1", 64),
					Reverse: mode == "reverse", Profile: "eco",
				}
				tc.StreamTLS, tc.StreamPin = option == "tls", pin
				if option == "adaptive" {
					tc.FECMode = catalog.FECAdaptive
				}
				tc.FakeTCPHandshake = option == "handshake"
				if mode == "carrier" {
					tc.Profile = "turbo"
				}
				if mode == "fou" {
					tc.Port = 24081
				}
				if err := tunnel.Normalize(&tc, nil); err != nil {
					panic(fmt.Sprintf("%s/%s: %v", m.Name, mode, err))
				}
				if err := tunnel.WriteEnv(filepath.Join(directory, row, role), tc); err != nil {
					panic(err)
				}
				if i == 0 {
					dst := tc.TunRemote4
					if tc.Method == "sit" || tc.Method == "ip6ip6" {
						dst = tc.CarrierRemote6
					}
					fmt.Printf("%s\t%s\t%t\n", row, dst, strings.HasPrefix(tunnel.Unit(tc), "ctunnel-engine@"))
				}
				a, b = b, a
			}
		}
	}
}

func probe(path string) {
	e, err := tunnel.ParseEnv(path)
	if err != nil {
		panic(err)
	}
	lanes, err := strconv.Atoi(e["LANES"])
	if err != nil {
		panic(err)
	}
	tc := catalog.TunnelConfig{
		Name: e["NAME"], Role: e["ROLE"], Method: e["KIND"],
		LocalIP: e["LOCAL_IP"], RemoteIP: e["REMOTE_IP"],
		TunLocal4: e["TUN_LOCAL4"], TunRemote4: e["TUN_REMOTE4"],
		CarrierLocal6: e["CARRIER_LOCAL6"], CarrierRemote6: e["CARRIER_REMOTE6"],
		Reverse: e["REVERSE"] == "1", Carrier: e["CARRIER"] == "1", Lanes: lanes,
	}
	if !tunnel.VerifiedPeer(tc, tunnel.Status{Service: "active", LinkUp: true}) {
		fmt.Fprintln(os.Stderr, "peer verification failed")
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: matrix-fixture prepare DIRECTORY | probe ENV")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "prepare":
		prepare(os.Args[2])
	case "probe":
		probe(os.Args[2])
	default:
		os.Exit(2)
	}
}
