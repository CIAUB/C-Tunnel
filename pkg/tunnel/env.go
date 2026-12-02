package tunnel

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"ctunnel/pkg/atomicfile"
	"ctunnel/pkg/catalog"
)

// envMu keeps same-process readers from opening a file mid-replace on Windows.
var envMu sync.RWMutex

func EnvDir(storeDir string) string { return filepath.Join(storeDir, "tunnels") }

func EnvPath(storeDir, name string) string {
	return filepath.Join(EnvDir(storeDir), name+".env")
}

// Env renders the KEY="value" file sourced by ctunnel-kernel and read by ctunnel-engine.
// All values are validated by Normalize first, so none contain quotes or shell syntax.
func Env(tc catalog.TunnelConfig) string {
	var b strings.Builder
	put := func(k string, v any) { fmt.Fprintf(&b, "%s=\"%v\"\n", k, v) }
	put("NAME", tc.Name)
	put("INDEX", tc.Index)
	put("DEV", Dev(tc.Name))
	put("ROLE", tc.Role)
	put("KIND", tc.Method)
	put("LOCAL_IP", tc.LocalIP)
	put("REMOTE_IP", tc.RemoteIP)
	if tc.PathCount() > 1 {
		put("MULTIPATH", 1)
	}
	put("TUN_LOCAL4", tc.TunLocal4)
	put("TUN_REMOTE4", tc.TunRemote4)
	put("CARRIER_LOCAL6", tc.CarrierLocal6)
	put("CARRIER_REMOTE6", tc.CarrierRemote6)
	put("PORT", tc.Port)
	put("MTU", tc.MTU)
	put("SECRET", tc.Token)
	put("GRE_KEY", tc.GREKey)
	put("VNI", tc.VNI)
	put("TUNNEL_ID", tc.TunnelID)
	put("LANES", tc.Lanes)
	put("RATE_MBIT", tc.RateMbps)
	put("PADDING", tc.Padding)
	if tc.Reverse {
		put("REVERSE", 1)
	} else {
		put("REVERSE", 0)
	}
	if tc.Carrier {
		put("CARRIER", 1)
	}
	if tc.DirectL4 {
		put("DIRECT_L4", 1)
	}
	if tc.NoInterface {
		put("NO_INTERFACE", 1)
	}
	if tc.SendRealClientIP {
		put("SEND_REAL_CLIENT_IP", 1)
	}
	put("PROFILE", LiveProfile(tc))
	put("FORWARDS", strings.Join(tc.Ports, " "))
	if tc.FECMode != "" {
		put("FEC_MODE", tc.FECMode)
	}
	if tc.SNI != "" {
		put("SNI", tc.SNI)
	}
	if tc.StreamTLS {
		put("STREAM_TLS", 1)
		put("STREAM_PIN", tc.StreamPin)
		put("STREAM_PADDING", tc.StreamPadding)
		put("STREAM_JITTER_MS", tc.StreamJitterMS)
		put("STREAM_EDGE", tc.StreamEdge)
	}
	switch tc.Method {
	case catalog.MethodQUICDatagram:
		if tc.QUICObfuscate {
			put("QUIC_OBFUSCATE", 1)
		}
		put("QUIC_CONGESTION", tc.QUICCongestion)
	case "faketcp":
		if tc.FakeTCPHandshake {
			put("FAKETCP_HANDSHAKE", 1)
		}
		if tc.FakeTCPRSTGuard != nil {
			if *tc.FakeTCPRSTGuard {
				put("FAKETCP_RST_GUARD", 1)
			} else {
				put("FAKETCP_RST_GUARD", 0)
			}
		}
	case "wireguard":
		priv, _ := WireGuardKeys(tc.Token, tc.Role)
		_, peerPub := WireGuardKeys(tc.Token, catalog.PeerRole(tc.Role))
		put("WG_PRIVATE", priv)
		put("WG_PEER_PUBLIC", peerPub)
	case "xfrm-ipsec":
		spiOut, keyOut := ipsecSA(tc.Token, tc.Role)
		spiIn, keyIn := ipsecSA(tc.Token, catalog.PeerRole(tc.Role))
		put("IPSEC_SPI_OUT", spiOut)
		put("IPSEC_KEY_OUT", keyOut)
		put("IPSEC_SPI_IN", spiIn)
		put("IPSEC_KEY_IN", keyIn)
	}
	return b.String()
}

func WriteEnv(storeDir string, tc catalog.TunnelConfig) error {
	envMu.Lock()
	defer envMu.Unlock()
	if err := os.MkdirAll(EnvDir(storeDir), 0o700); err != nil {
		return err
	}
	// A shared .tmp name races between concurrent CLI and panel saves.
	f, err := os.CreateTemp(EnvDir(storeDir), "."+tc.Name+"-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(Env(tc)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return atomicfile.Replace(tmp, EnvPath(storeDir, tc.Name))
}

// ParseEnv reads a file written by Env.
func ParseEnv(path string) (map[string]string, error) {
	envMu.RLock()
	defer envMu.RUnlock()
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, sc.Err()
}
