// ctunnel-engine carries the userspace tunnels: the UDP-Crypt transports and the
// raw-IP EoIP / EtherIP bridges. One process serves one tunnel; systemd starts it
// as ctunnel-engine@<name>.service with the tunnel's env file.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/dpi"
	"ctunnel/pkg/hostip"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/streamtls"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/version"
)

type config struct {
	envPath                string
	overrides              map[string]string
	kind, role, dev        string
	name                   string
	localIP, remoteIP      string
	path                   hostip.Path
	port                   int
	secret                 string
	tunnelID               uint16
	padding                uint8
	rateMbps               int
	profile                string
	reverse                bool
	carrier                bool
	noInterface            bool
	forwards, sni          string // layer-4 transports, zero-interface mode, and stealth-ws
	sendRealClientIP       bool
	streamTLS              bool
	streamPin              string
	streamIdentityPath     string
	streamPadding          int
	streamJitter           time.Duration
	streamEdge             string
	quicObfuscate          bool
	quicCongestion         string
	fecMode                string
	fakeTCPHandshake       bool
	fakeTCPDisableRSTGuard bool
}

func isStreamStealth(kind string) bool {
	return kind == "stealth-tcp" || kind == "stealth-ws"
}

func (c config) isPassive() bool {
	if isStreamStealth(c.kind) {
		if c.reverse {
			return c.role == "iran"
		}
		return c.role == "kharej"
	}
	if c.carrier && !c.reverse {
		return c.role == "kharej"
	}
	if (catalog.IsL4(c.kind) || c.noInterface) && !c.reverse {
		return c.role == "kharej"
	}
	return c.reverse && c.role == "iran"
}

func main() {
	cfgPath := flag.String("config", "", "tunnel env file, e.g. /etc/ctunnel/tunnels/t1.env")
	selfTest := flag.Bool("selftest", false, "run the framing / crypto self-test and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	sendRealClientIP := flag.Bool("send-real-client-ip", false, "override SEND_REAL_CLIENT_IP (PROXY v2 for TCP forwards)")
	fecMode := flag.String("fec-mode", "", "override FEC_MODE (fixed or adaptive)")
	fakeTCPHandshake := flag.Bool("faketcp-handshake", false, "override FAKETCP_HANDSHAKE")
	fakeTCPRSTGuard := flag.Bool("faketcp-rst-guard", true, "override FAKETCP_RST_GUARD")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Println("ctunnel-engine", version.Version)
		return
	case *selfTest:
		if err := runSelfTest(); err != nil {
			log.Fatalf("self-test failed: %v", err)
		}
		fmt.Println("self-test passed")
		return
	case *cfgPath == "":
		log.Fatal("usage: ctunnel-engine -config /etc/ctunnel/tunnels/<name>.env")
	}

	overrides := make(map[string]string)
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "send-real-client-ip":
			overrides["SEND_REAL_CLIENT_IP"] = strconv.FormatBool(*sendRealClientIP)
		case "fec-mode":
			overrides["FEC_MODE"] = *fecMode
		case "faketcp-handshake":
			overrides["FAKETCP_HANDSHAKE"] = strconv.FormatBool(*fakeTCPHandshake)
		case "faketcp-rst-guard":
			overrides["FAKETCP_RST_GUARD"] = strconv.FormatBool(*fakeTCPRSTGuard)
		}
	})
	cfg, err := loadConfigWithOverrides(*cfgPath, overrides)
	if err != nil {
		log.Fatal(err)
	}
	restoreMemLimit := applyEngineMemoryLimit(cfg.kind)
	defer restoreMemLimit()
	diagCtx, diagCancel := context.WithCancel(context.Background())
	stopDiag := startDiagSignalHandler(diagCtx, os.Stderr)
	defer func() {
		diagCancel()
		stopDiag()
	}()
	log.Printf("ctunnel-engine %s: %s [%s] tunnel %s, role %s, peer %s, gomemlimit=%s", version.Version, cfg.kind, catalog.ProfileLabel(cfg.profile), cfg.dev, cfg.role, cfg.remoteIP, formatMemoryLimit(debug.SetMemoryLimit(-1)))

	switch {
	case catalog.IsL4(cfg.kind) || cfg.noInterface:
		err = runL4(cfg)
	case isStreamStealth(cfg.kind) || ((cfg.reverse || cfg.carrier) && !isUDPCrypt(cfg.kind) && cfg.kind != "wireguard"):
		err = runReverseCarrier(cfg)
	case cfg.kind == "eoip" || cfg.kind == "etherip":
		err = runRawBridge(cfg)
	default:
		err = runUDPCrypt(cfg)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func markReady(cfg config) {
	if err := tunnel.MarkEngineReady(cfg.name, os.Getenv("INVOCATION_ID")); err != nil {
		log.Printf("publish tunnel readiness: %v", err)
	}
}

func loadConfig(path string) (config, error) {
	return loadConfigWithOverrides(path, nil)
}

func loadConfigWithOverrides(path string, overrides map[string]string) (config, error) {
	env, err := tunnel.ParseEnv(path)
	if err != nil {
		return config{}, err
	}
	for k, v := range overrides {
		env[k] = v
	}
	rev := env["REVERSE"] == "1" || env["REVERSE"] == "true"
	car := env["CARRIER"] == "1" || env["CARRIER"] == "true"
	directL4 := env["DIRECT_L4"] == "1" || env["DIRECT_L4"] == "true"
	noInterface := env["NO_INTERFACE"] == "1" || env["NO_INTERFACE"] == "true"
	m, ok := catalog.LookupMethod(env["KIND"])
	if !ok || (!m.Userspace && !rev && !car) {
		return config{}, fmt.Errorf("%s: KIND %q is not an engine transport", path, env["KIND"])
	}
	if noInterface && !m.SupportsNoInterface() {
		noInterface = false
	}
	port, _ := strconv.Atoi(env["PORT"])
	tid, _ := strconv.Atoi(env["TUNNEL_ID"])
	pad, _ := strconv.Atoi(env["PADDING"])
	rateMbps, _ := strconv.Atoi(env["RATE_MBIT"])
	prof, okProf := catalog.NormalizeProfile(env["PROFILE"])
	if !okProf || env["PROFILE"] == "" {
		if car && !rev {
			prof = catalog.ProfileTurbo
		} else {
			prof = catalog.ProfileEco
		}
	}
	cfg := config{
		envPath:     path,
		overrides:   overrides,
		kind:        m.Name,
		name:        env["NAME"],
		role:        env["ROLE"],
		dev:         env["DEV"],
		localIP:     env["LOCAL_IP"],
		remoteIP:    env["REMOTE_IP"],
		port:        port,
		secret:      env["SECRET"],
		tunnelID:    uint16(tid),
		padding:     uint8(min(max(pad, 0), 255)),
		rateMbps:    max(rateMbps, 0),
		profile:     prof,
		reverse:     rev || (m.L4() && !directL4),
		carrier:     car,
		noInterface: noInterface,
		forwards:    env["FORWARDS"],
		sni:         env["SNI"],
	}
	if cfg.dev == "" || (cfg.remoteIP == "" && !cfg.isPassive()) || (cfg.role != "iran" && cfg.role != "kharej") {
		return config{}, fmt.Errorf("%s: DEV, REMOTE_IP and ROLE are required", path)
	}
	if (m.Crypt() || cfg.reverse || cfg.carrier || m.L4()) && (cfg.secret == "" || (cfg.port <= 0 && m.NeedsPort)) {
		return config{}, fmt.Errorf("%s: SECRET and PORT are required for %s", path, m.Name)
	}
	switch env["MULTIPATH"] {
	case "", "0", "false":
	case "1", "true":
		cfg.path, err = hostip.ParsePath(cfg.localIP, cfg.remoteIP)
		if err != nil {
			return config{}, fmt.Errorf("%s: %w", path, err)
		}
		if env["STREAM_EDGE"] != "" {
			return config{}, fmt.Errorf("%s: MULTIPATH is incompatible with STREAM_EDGE", path)
		}
	default:
		return config{}, fmt.Errorf("%s: invalid MULTIPATH", path)
	}
	if cfg.name == "" {
		cfg.name = cfg.dev
	}
	switch env["SEND_REAL_CLIENT_IP"] {
	case "", "0", "false":
	case "1", "true":
		if !(catalog.TunnelConfig{Method: cfg.kind, NoInterface: cfg.noInterface}).InterfaceLess() {
			return config{}, fmt.Errorf("%s: SEND_REAL_CLIENT_IP requires TCP port forwarding", path)
		}
		cfg.sendRealClientIP = true
	default:
		return config{}, fmt.Errorf("%s: invalid SEND_REAL_CLIENT_IP", path)
	}
	var valid bool
	cfg.fecMode, valid = catalog.NormalizeFECMode(env["FEC_MODE"])
	if !valid {
		return config{}, fmt.Errorf("%s: invalid FEC_MODE (use fixed or adaptive)", path)
	}
	mode := catalog.TunnelConfig{Method: cfg.kind, NoInterface: cfg.noInterface}
	if cfg.fecMode == catalog.FECAdaptive && !mode.SupportsAdaptiveFEC() {
		return config{}, fmt.Errorf("%s: adaptive FEC is unsupported for %s in this mode", path, cfg.kind)
	}
	for _, setting := range []struct {
		key   string
		value *bool
	}{
		{"FAKETCP_HANDSHAKE", &cfg.fakeTCPHandshake},
		{"FAKETCP_RST_GUARD", &cfg.fakeTCPDisableRSTGuard},
	} {
		raw := env[setting.key]
		if raw == "" {
			continue
		}
		if cfg.kind != "faketcp" {
			return config{}, fmt.Errorf("%s: %s requires faketcp", path, setting.key)
		}
		value, err := strconv.ParseBool(raw)
		if err != nil {
			return config{}, fmt.Errorf("%s: invalid %s", path, setting.key)
		}
		if setting.key == "FAKETCP_RST_GUARD" {
			value = !value
		}
		*setting.value = value
	}
	streamTLSSetting := env["STREAM_TLS"]
	if m.CoreEngine() {
		if !rev || directL4 || car || env["QUIC_CONGESTION"] != "" || env["QUIC_OBFUSCATE"] != "" || env["FEC_MODE"] != "" {
			return config{}, fmt.Errorf("%s: %s requires Reverse mode without QUIC or FEC options", path, m.Name)
		}
		// NormalizeFECMode defaults to fixed for KCP. Neither original has a FEC layer.
		cfg.fecMode = ""
	}
	if m.RequiresPinnedTLS() {
		if streamTLSSetting == "0" || streamTLSSetting == "false" {
			return config{}, fmt.Errorf("%s: %s requires pinned TLS 1.3", path, cfg.kind)
		}
		if streamTLSSetting == "" {
			streamTLSSetting = "1"
		}
	}
	if cfg.kind == catalog.MethodQUICDatagram {
		var ok bool
		cfg.quicCongestion, ok = catalog.NormalizeQUICCongestion(env["QUIC_CONGESTION"])
		if !ok {
			return config{}, fmt.Errorf("%s: invalid QUIC_CONGESTION (use reno or bbr)", path)
		}
		switch env["QUIC_OBFUSCATE"] {
		case "", "0", "false":
		case "1", "true":
			cfg.quicObfuscate = true
		default:
			return config{}, fmt.Errorf("%s: invalid QUIC_OBFUSCATE", path)
		}
	}
	switch streamTLSSetting {
	case "", "0", "false":
	case "1", "true":
		cfg.streamTLS = true
		mode := catalog.TunnelConfig{Method: cfg.kind, Reverse: cfg.reverse, Carrier: cfg.carrier}
		if !mode.SupportsStreamTLS() {
			return config{}, fmt.Errorf("%s: STREAM_TLS is unsupported for %s", path, cfg.kind)
		}
		cfg.streamPin = env["STREAM_PIN"]
		if !cfg.isPassive() && !streamtls.ValidPin(cfg.streamPin) {
			return config{}, tunnel.ErrStreamPeerIdentityRequired
		}
		storeDir := filepath.Dir(path)
		if filepath.Base(storeDir) == "tunnels" {
			storeDir = filepath.Dir(storeDir)
		}
		cfg.streamIdentityPath = streamtls.IdentityPath(storeDir)
		if raw := env["STREAM_PADDING"]; raw != "" {
			cfg.streamPadding, err = strconv.Atoi(raw)
			if err != nil || cfg.streamPadding < 0 || cfg.streamPadding > streamtls.MaxPadding {
				return config{}, fmt.Errorf("%s: invalid STREAM_PADDING", path)
			}
		}
		if raw := env["STREAM_JITTER_MS"]; raw != "" {
			ms, err := strconv.Atoi(raw)
			if err != nil || ms < 0 || ms > int(streamtls.MaxJitter/time.Millisecond) {
				return config{}, fmt.Errorf("%s: invalid STREAM_JITTER_MS", path)
			}
			cfg.streamJitter = time.Duration(ms) * time.Millisecond
		}
		cfg.streamEdge = env["STREAM_EDGE"]
		if cfg.streamEdge != "" && ((cfg.kind != "wss" && cfg.kind != "wssmux") || !l4.ValidStreamEdge(cfg.streamEdge)) {
			return config{}, fmt.Errorf("%s: invalid STREAM_EDGE for %s", path, cfg.kind)
		}
		if m.RequiresPinnedTLS() && (cfg.streamPadding != 0 || cfg.streamJitter != 0) {
			return config{}, fmt.Errorf("%s: %s does not support STREAM_PADDING or STREAM_JITTER_MS", path, cfg.kind)
		}
	default:
		return config{}, fmt.Errorf("%s: invalid STREAM_TLS", path)
	}
	return cfg, nil
}

func workerCount(kind, profile string) int {
	// Both rudp-fec and game-fec maintain sequential FEC group counters and XOR
	// parity buffers; parallel workers would interleave group IDs and corrupt FEC.
	if kind == string(dpi.ProfileRUDPFEC) || kind == string(dpi.ProfileGameFEC) {
		return 1
	}
	cpus := runtime.NumCPU()
	switch p, _ := catalog.NormalizeProfile(profile); p {
	case catalog.ProfileHyper:
		return min(max(cpus*2, 4), 16)
	case catalog.ProfileTurbo:
		return min(max(cpus, 2), 8)
	default: // ProfileEco
		return min(max(cpus/2, 1), 2)
	}
}

func socketBufferFor(profile string) int {
	switch p, _ := catalog.NormalizeProfile(profile); p {
	case catalog.ProfileHyper:
		return 32 << 20
	case catalog.ProfileTurbo:
		return 16 << 20
	default: // ProfileEco
		return 4 << 20
	}
}

func openDevice(cfg config, vnet bool) (*os.File, error) {
	f, err := openTun(cfg.dev, cfg.kind == "eoip" || cfg.kind == "etherip", vnet)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w (is the interface created by ctunnel-kernel?)", cfg.dev, err)
	}
	return f, nil
}

func openDevices(cfg config, n int, vnet bool) ([]*os.File, func(), error) {
	first, err := openDevice(cfg, vnet)
	if err != nil {
		return nil, nil, err
	}
	devs := []*os.File{first}
	for i := 1; i < n; i++ {
		f, err := openDevice(cfg, vnet)
		if err != nil {
			break
		}
		devs = append(devs, f)
	}
	cleanup := func() {
		for _, f := range devs {
			_ = f.Close()
		}
	}
	return devs, cleanup, nil
}
