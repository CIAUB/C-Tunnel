package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"ctunnel/pkg/atomicfile"
	"ctunnel/pkg/catalog"
	"ctunnel/pkg/l4"
	"ctunnel/pkg/tunnel"
)

// Each service runs one tunnel. Respect an operator override or a tighter
// runtime setting, and leave all other transports unchanged.
func applyAtlasMemoryLimit(kind string) func() {
	if kind == catalog.MethodAtlas && os.Getenv("GOMEMLIMIT") == "" && debug.SetMemoryLimit(-1) > 512<<20 {
		previous := debug.SetMemoryLimit(512 << 20)
		return func() { debug.SetMemoryLimit(previous) }
	}
	return func() {}
}

// runL4 serves a layer-4 tunnel (pkg/l4) in either Reverse or Direct mode.
// With no interface to count on, it publishes its byte counters and local
// control/probe sockets under tunnel.L4Dir/<dev>.
func runL4(cfg config) error {
	restore := applyAtlasMemoryLimit(cfg.kind)
	defer restore()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return runL4Context(ctx, cfg)
}

func runL4Context(ctx context.Context, cfg config) error {
	dir := filepath.Join(tunnel.L4Dir, cfg.dev)
	carrier, err := l4Config(cfg, dir)
	if err != nil {
		return err
	}
	if cfg.envPath != "" {
		var enabled atomic.Bool
		enabled.Store(cfg.sendRealClientIP)
		stop, err := serveRealIPReload(cfg, &enabled)
		if err != nil {
			log.Printf("real client IP live updates unavailable: %v", err)
		} else {
			defer stop()
			carrier.RealClientIPEnabled = enabled.Load
		}
	}
	carrier.OnReady = func() { markReady(cfg) }
	st := &l4.Stats{}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() { defer close(finished); publishL4(cfg, st, done) }()
	err = l4.Run(ctx, carrier, st)
	close(done)
	<-finished
	writeL4Counters(cfg, st, l4Key, nil)
	return err
}

func l4Config(cfg config, dir string) (l4.Config, error) {
	forwards, err := l4.ParseForwards(strings.Fields(cfg.forwards))
	if err != nil {
		return l4.Config{}, err
	}
	var udpBackendIPv6 bool
	if value := os.Getenv("L4_UDP_BACKEND_IPV6"); value != "" {
		udpBackendIPv6, err = strconv.ParseBool(value)
		if err != nil {
			return l4.Config{}, fmt.Errorf("invalid L4_UDP_BACKEND_IPV6: %w", err)
		}
	}
	pinPath := ""
	if base := filepath.Base(cfg.name); base != "" && base != "." && base != string(filepath.Separator) && base == cfg.name {
		pinPath = filepath.Join("/etc/ctunnel/tunnels", base+".peerpin")
	}
	return l4.Config{
		Role:               cfg.role,
		Transport:          cfg.kind,
		Direct:             !cfg.reverse,
		Port:               cfg.port,
		LocalIP:            cfg.localIP,
		UDPBackendIPv6:     udpBackendIPv6,
		RemoteIP:           cfg.remoteIP,
		Path:               cfg.path,
		Token:              cfg.secret,
		Forwards:           forwards,
		SNI:                cfg.sni,
		LocalSocket:        filepath.Join(dir, "tg.sock"),
		ProbeSocket:        filepath.Join(dir, "probe.sock"),
		PeerPinPath:        pinPath,
		RateMbps:           cfg.rateMbps,
		Padding:            int(cfg.padding),
		Profile:            cfg.profile,
		Logf:               log.Printf,
		SendRealClientIP:   cfg.sendRealClientIP,
		StreamTLS:          cfg.streamTLS,
		StreamPin:          cfg.streamPin,
		StreamIdentityPath: cfg.streamIdentityPath,
		StreamPadding:      cfg.streamPadding,
		StreamJitter:       cfg.streamJitter,
		StreamEdge:         cfg.streamEdge,
		QUICObfuscate:      cfg.quicObfuscate,
		QUICCongestion:     cfg.quicCongestion,
		FECMode:            cfg.fecMode,
	}, nil
}

var l4Key = func() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "l4-" + hex.EncodeToString(b)
}()

func publishL4(cfg config, st *l4.Stats, done <-chan struct{}) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	// Only cache successful writes. Republish once a minute to repair a
	// runtime directory removed by an administrator or cleanup job.
	last := make(map[string]string, 6)
	for tick := 0; ; tick++ {
		if tick%30 == 0 {
			clear(last)
		}
		writeL4Counters(cfg, st, l4Key, last)
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}

func writeL4Counters(cfg config, st *l4.Stats, key string, last map[string]string) {
	dir := filepath.Join(tunnel.L4Dir, cfg.dev)
	if len(last) == 0 {
		if err := os.MkdirAll(filepath.Join(dir, "statistics"), 0o755); err != nil {
			return
		}
	}
	rx, tx := st.Up.Load(), st.Down.Load()
	if cfg.role == "kharej" {
		rx, tx = tx, rx
	}
	files := map[string]string{
		"ifindex":             key,
		"links":               strconv.FormatInt(st.Links.Load(), 10),
		"statistics/rx_bytes": strconv.FormatInt(rx, 10),
		"statistics/tx_bytes": strconv.FormatInt(tx, 10),
	}
	if cfg.kind == catalog.MethodAtlas {
		path, snap := st.AtlasStatus()
		limit := debug.SetMemoryLimit(-1)
		if limit == math.MaxInt64 {
			limit = 0
		}
		files["atlas"] = fmt.Sprintf("%s %d %d %d %d %d %d %d", path, snap.Switches, snap.BufferBytes, snap.BufferLimit, snap.BufferPeak, snap.Backpressure, limit, snap.UDPQueuedBytes)
	}
	if peer := st.GetPeerIP(); peer != "" {
		files["peer_ip"] = peer
	}
	for name, v := range files {
		if prev, ok := last[name]; ok && prev == v {
			continue
		}
		if writeFileAtomic(filepath.Join(dir, name), v+"\n") && last != nil {
			last[name] = v
		}
	}
}

func writeFileAtomic(path, text string) bool {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return false
	}
	if atomicfile.Replace(tmp, path) != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}
