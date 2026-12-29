package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/conntest"
	"ctunnel/pkg/health"
	"ctunnel/pkg/hostip"
	"ctunnel/pkg/localproxy"
	"ctunnel/pkg/schedule"
	"ctunnel/pkg/speedtest"
	"ctunnel/pkg/streamtls"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/version"
	"ctunnel/pkg/webpanel"
)

// StoreDir holds state.json and the per-tunnel env files.
var StoreDir = "/etc/ctunnel"

func loadStore() (*catalog.Store, bool) {
	st, err := catalog.LoadStore(StoreDir)
	if err != nil {
		Err(err.Error())
		Pause()
		return nil, false
	}
	return st, true
}

func RunInteractiveMenu() {
	for {
		Header()
		Opt("0", "Connection Test", "which methods pass between two servers, and speed")
		Opt("1", "Setup Iran", "new tunnel from this server to a kharej server")
		Opt("2", "Setup Kharej", "paste the link printed on the iran server")
		Opt("3", "Manage", "tunnels, status, health, tests")
		Opt("4", "Web Panel", "address, login code, port")
		Opt("5", "Optimize", "BBR, buffers, forwarding")
		Opt("6", "Backup & Restore", "all tunnels in one file")
		Opt("7", "Update", "latest GitHub release")
		Opt("8", "Uninstall", "remove tunnels and C-Tunnel")
		Opt("9", "Exit", "")
		fmt.Println()
		Rule()

		choice, ok := AskChoice("Enter your choice [0-9]")
		if !ok {
			fmt.Println()
			return
		}
		switch choice {
		case "0":
			ConnectionTestScreen()
		case "1":
			setupWizard("iran")
		case "2":
			setupKharej()
		case "3":
			manageMenu()
		case "4":
			webPanelMenu()
		case "5":
			optimizeScreen()
		case "6":
			backupRestoreMenu()
		case "7":
			updateMenu()
		case "8":
			uninstallScreen()
		case "9", "q", "exit":
			fmt.Println()
			return
		}
	}
}

// ─── Setup ───────────────────────────────────────────────────────────────────

// methodGroup is one step of the method menu: a family is split into a few
// groups of related methods, so no list is long enough to get lost in.
type methodGroup struct {
	title, desc string
	methods     []string
}

type methodFamily struct {
	family          catalog.Family
	title           string
	direct, reverse string // description in each mode; empty = not offered
	groups          []methodGroup
}

const originalsFamily catalog.Family = "Originals"

// Keep transport families intact in configs, links and runtime routing.
func testFamily(m catalog.MethodSpec) catalog.Family {
	if m.CoreEngine() {
		return originalsFamily
	}
	return m.Family
}

var methodMenu = []methodFamily{
	{catalog.FamilyReverseL4, "Layer 4",
		"",
		"Reverse TCP and UDP port forwarding (Kharej dials Iran)",
		[]methodGroup{
			{"TCP", "tcp, tcpmux", []string{"tcp", "tcpmux"}},
			{"WS", "WebSocket · ws, wsmux", []string{"ws", "wsmux"}},
			{"WSS", "WebSocket Secure (TLS) · wss, wssmux", []string{"wss", "wssmux"}},
			{"UDP (KCP)", "KCP over UDP with AES", []string{"udp"}},
			{"QUIC", "TCP streams and UDP datagrams with pinned TLS 1.3", []string{catalog.MethodQUICDatagram}},
			{"Fake TCP", "TCP-header UDP tunnel with AEAD", []string{catalog.MethodFakeTCP}},
		}},
	{originalsFamily, "C-Tunnel Originals", "C-Tunnel Originals · Gaming", "C-Tunnel Originals · Core Engines and Gaming", []methodGroup{
		{"Core Engines", "Reverse forwarding over pinned TLS 1.3", []string{catalog.MethodAtlas, catalog.MethodHelios}},
		{"Gaming", "Low latency, loss recovery or duplicate delivery", []string{"game-udp", "game-fec", "game-dup"}},
		{"Gaming L4 Port-Forward", "game-kcp: NoDelay KCP + fast UDP forwarding without TUN", []string{"game-kcp"}},
	}},
	{catalog.FamilyStealth, "Stealth",
		"Encrypted Direct L3 tunnels over TCP and WebSocket",
		"Encrypted Reverse L3 tunnels over TCP and WebSocket",
		[]methodGroup{
			{"Stealth Stream (TCP / WS)", "stealth-tcp (multi-stream TCP) and stealth-ws (encrypted WebSocket)", []string{"stealth-tcp", "stealth-ws"}},
		}},
	{catalog.FamilyKernelL3, "L3 kernel",
		"IPIP, GRE, xGRE and WireGuard",
		"IPIP, GRE and xGRE over a multi-stream TCP carrier",
		[]methodGroup{
			{"GRE / xGRE", "xgre, gre", []string{"xgre", "gre"}},
			{"IPIP", "IPv4-in-IPv4", []string{"ipip"}},
			{"WireGuard", "Kernel WireGuard", []string{"wireguard"}},
		}},
	{catalog.FamilyKernelL2, "L2 kernel (MikroTik)",
		"EoIP (raw GRE) and VXLAN (Ethernet over UDP)",
		"", // Direct only (no frp+ on L2)
		[]methodGroup{
			{"MikroTik L2", "eoip, vxlan", []string{"eoip", "vxlan"}},
		}},
}

// methodOpt is how a method is listed in the given mode.
func methodOpt(m catalog.MethodSpec, reverse bool) MenuOpt {
	desc := m.Summary
	if desc == "" {
		desc = m.Title
	}
	if !reverse || m.L4() {
		return MenuOpt{Title: m.Name, Desc: desc}
	}
	if m.SupportsFRP {
		return MenuOpt{Title: "frp+" + m.Name, Desc: "Multi-stream TCP carrier + " + m.Title}
	}
	return MenuOpt{Title: "rev+" + m.Name, Desc: "Reverse " + desc}
}

// chooseMethod asks for mode, family of methods, group and method.
func chooseMethod(useIPv6 bool) (catalog.MethodSpec, bool, bool) {
	none := func() (catalog.MethodSpec, bool, bool) { return catalog.MethodSpec{}, false, false }
	mode := ChooseOpt("Tunnel Mode", []MenuOpt{
		{"REVERSE", "Anti-DPI Reverse (Kharej dials into Iran; hides Kharej IP)"},
		{"DIRECT", "Direct tunnel (Iran connects to Kharej; supports ECO / TURBO / HYPER)"},
	})
	if mode == 0 {
		return none()
	}
	reverse := mode == 1
	label := "DIRECT"
	if reverse {
		label = "REVERSE"
	}
	usable := func(name string) (catalog.MethodSpec, bool) {
		m, ok := catalog.LookupMethod(name)
		if !ok || !m.Available(reverse) || (useIPv6 && !m.SupportsIPv6Endpoint() && !m.SupportsFRP) || (!useIPv6 && m.IPv6Underlay) {
			return catalog.MethodSpec{}, false
		}
		return m, true
	}

	var fams []methodFamily
	var famOpts []MenuOpt
	for _, f := range methodMenu {
		desc := f.direct
		if reverse {
			desc = f.reverse
		}
		if useIPv6 && desc != "" && f.family != originalsFamily {
			desc = "Methods that support IPv6 endpoints"
		}
		if desc == "" {
			continue
		}
		count := 0
		for _, g := range f.groups {
			for _, n := range g.methods {
				if _, ok := usable(n); ok {
					count++
				}
			}
		}
		if count > 0 {
			fams = append(fams, f)
			famOpts = append(famOpts, MenuOpt{
				Title: fmt.Sprintf("%s (%d)", f.title, count),
				Desc:  desc,
			})
		}
	}
	Header()
	fi := ChooseOpt("Tunnel Layer ("+label+")", famOpts)
	if fi == 0 {
		return none()
	}
	fam := fams[fi-1]

	var groups []methodGroup
	var groupOpts []MenuOpt
	for _, g := range fam.groups {
		var names []string
		for _, n := range g.methods {
			if _, ok := usable(n); ok {
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			groups = append(groups, methodGroup{g.title, g.desc, names})
			groupOpts = append(groupOpts, MenuOpt{Title: g.title, Desc: g.desc})
		}
	}
	group := groups[0]
	if len(groups) > 1 {
		Header()
		gi := ChooseOpt(fam.title+" ("+label+")", groupOpts)
		if gi == 0 {
			return none()
		}
		group = groups[gi-1]
	}

	var methods []catalog.MethodSpec
	var opts []MenuOpt
	for _, n := range group.methods {
		m, _ := usable(n)
		methods = append(methods, m)
		opts = append(opts, methodOpt(m, reverse))
	}
	if len(methods) == 1 {
		return methods[0], reverse, true
	}
	Header()
	i := ChooseOpt(fam.title+" · "+group.title+" ("+label+")", opts)
	if i == 0 {
		return none()
	}
	return methods[i-1], reverse, true
}

func askInt(prompt string, def int) int {
	v, err := strconv.Atoi(Ask(prompt, strconv.Itoa(def)))
	if err != nil {
		return def
	}
	return v
}

func setupWizard(role string) {
	st, ok := loadStore()
	if !ok {
		return
	}
	Header()
	useIPv6 := Confirm("Use IPv6?", false)
	m, rev, ok := chooseMethod(useIPv6)
	if !ok {
		return
	}
	Header()
	modeLabel := m.Name
	if rev {
		modeLabel += " (Reverse)"
	}
	Title("Setup " + role + " — " + modeLabel)

	tc := catalog.TunnelConfig{
		Role:    role,
		Method:  m.Name,
		Reverse: rev,
		Index:   tunnel.NextIndex(st.Tunnels),
	}
	ipv6CarrierRequired := useIPv6 && !rev && m.SupportsFRP && !m.SupportsIPv6Endpoint()
	if ipv6CarrierRequired {
		tc.Carrier = true
		tc.Profile = catalog.ProfileTurbo
		Subtle("This method needs a TURBO or HYPER TCP carrier for IPv6 endpoints.")
	}
	if rev && m.SupportsNoInterface() {
		Subtle("Zero-interface mode forwards TCP & UDP ports directly without creating a TUN interface in `ip a`.")
		tc.NoInterface = Confirm("Use zero-interface mode (recommended, keeps interfaces clean)?", true)
	}
	noIface := tc.InterfaceLess()
	ipLabel := "IP"
	var defLocal string
	if useIPv6 {
		ipLabel = "IPv6"
		if noIface || tc.Reverse || m.StreamStealth() {
			defLocal = publicIP(true)
		} else {
			defLocal = hostip.Local6()
		}
	} else if noIface || tc.Reverse || m.StreamStealth() {
		defLocal = publicIP(false)
	} else {
		defLocal = bindIP()
	}
	tc.LocalIP = Ask("This server "+ipLabel, defLocal)
	remPrompt := "Remote server " + ipLabel
	if tc.Reverse && role == "iran" {
		remPrompt += " (optional in reverse mode, Enter = Kharej dials in)"
	} else if !tc.Reverse && role == "kharej" && (noIface || m.StreamStealth()) {
		remPrompt = "Iran server " + ipLabel + " (optional, Enter = Iran dials in)"
	} else if role == "kharej" {
		remPrompt = "Iran server " + ipLabel
	}
	if !(noIface && tc.Reverse && role == "iran") && !(noIface && !tc.Reverse && role == "kharej") {
		tc.RemoteIP = Ask(remPrompt, "")
	}
	for _, address := range []string{tc.LocalIP, tc.RemoteIP} {
		if ip := net.ParseIP(address); ip != nil && (ip.To4() == nil) != useIPv6 {
			family := "IPv4"
			if useIPv6 {
				family = "IPv6"
			}
			Err(fmt.Sprintf("Address %q must use %s.", address, family))
			Pause()
			return
		}
	}
	if Confirm("Configure alternate IP paths for failover?", false) {
		if tc.RemoteIP == "" {
			tc.RemoteIP = Ask("Primary peer IP", "")
		}
		Subtle("Enter up to seven comma-separated addresses in matching order. Leave one side empty to reuse its primary IP.")
		tc.LocalAlternates = strings.Fields(strings.ReplaceAll(Ask("Alternate local IPs", ""), ",", " "))
		tc.RemoteAlternates = strings.Fields(strings.ReplaceAll(Ask("Alternate peer IPs", ""), ",", " "))
	}
	indexPrompt := "Subnet index 1-250 (10.77.N.0/30 — change if Kharej already uses this index)"
	if tunnel.IPv6Only(m.Name) {
		indexPrompt = "Subnet index 1-250 (IPv6 subnet fd77:<hex index>::/64)"
	}
	if noIface {
		indexPrompt = "Tunnel index 1-250 (no TUN interface; change if needed)"
	}
	for {
		idx := askInt(indexPrompt, tc.Index)
		if idx < 1 || idx > tunnel.MaxIndex {
			Warn(fmt.Sprintf("Index must be between 1 and %d.", tunnel.MaxIndex))
			continue
		}
		takenBy := ""
		for _, o := range st.Tunnels {
			if o.Index == idx {
				takenBy = o.Name
				break
			}
		}
		if takenBy != "" {
			Warn(fmt.Sprintf("Index %d is already used on this server by %q (next free: %d).", idx, takenBy, tunnel.NextIndex(st.Tunnels)))
			continue
		}
		tc.Index = idx
		break
	}
	tc.Name = Ask("Tunnel name (max 10: a-z 0-9 -, Enter = ir-<port> or kh-<port>)", "")
	for {
		prompt := "Secret token, same on both servers (Enter = random)"
		if role == "kharej" {
			prompt = "Secret token from the iran server"
		}
		in := Ask(prompt, "")
		if in == "" && role == "iran" {
			break // Normalize generates one; it is shown with the link
		}
		if _, err := catalog.TokenFromSecret(in); err != nil {
			Err(err.Error())
			continue
		}
		tc.Token = in
		break
	}
	if !noIface {
		if tunnel.IPv6Only(m.Name) {
			iranTun := Ask("Iran local tunnel IPv6", fmt.Sprintf("fd77:%x::1", tc.Index))
			kharejTun := Ask("Kharej local tunnel IPv6", fmt.Sprintf("fd77:%x::2", tc.Index))
			if role == "kharej" {
				iranTun, kharejTun = kharejTun, iranTun
			}
			tc.CarrierLocal6, tc.CarrierRemote6 = iranTun, kharejTun
		} else {
			iranTun := Ask("Iran local tunnel IPv4", fmt.Sprintf("10.77.%d.1", tc.Index))
			kharejTun := Ask("Kharej local tunnel IPv4", fmt.Sprintf("10.77.%d.2", tc.Index))
			if role == "kharej" {
				iranTun, kharejTun = kharejTun, iranTun
			}
			tc.TunLocal4, tc.TunRemote4 = iranTun, kharejTun
		}
	}

	// Defaults are computed by Normalize; ask only what the method needs.
	probe := tc
	if err := tunnel.Normalize(&probe, nil); err != nil && !strings.Contains(err.Error(), "already") {
		Err(err.Error())
		Pause()
		return
	}
	switch {
	case m.Name == "icmp":
		// no port: the echo identifier comes from the secret
	case m.L4() && role == "kharej":
		tc.Port = askInt("Tunnel port (the same as on the Iran server)", probe.Port)
	case m.L4():
		proto := "TCP"
		switch m.Name {
		case "udp", "game-kcp", catalog.MethodQUICDatagram, catalog.MethodFakeTCP:
			proto = "UDP"
		case catalog.MethodAtlas:
			proto = "TCP and UDP"
		}
		tc.Port = askInt("Tunnel port ("+proto+"; Kharej dials it)", probe.Port)
	case tc.Reverse && !m.NeedsPort:
		tc.Port = askInt("Carrier TCP port (multi-stream BBR TCP)", probe.Port)
	case m.StreamStealth():
		if tc.Reverse {
			tc.Port = askInt("Stealth TCP/WS port (Kharej dials Iran)", probe.Port)
		} else {
			tc.Port = askInt("Stealth TCP/WS port (Iran dials Kharej)", probe.Port)
		}
	case m.NeedsPort:
		tc.Port = askInt("Tunnel port", probe.Port)
	case m.SupportsFOU:
		tc.Port = askInt("Wrap in UDP/FOU port (0 = off, raw IP)", 0)
	}
	if m.Name == "eoip" {
		tc.TunnelID = uint16(askInt("EoIP tunnel-id (must match MikroTik)", int(probe.TunnelID)))
	}
	if m.SupportsLanes {
		tc.Lanes = askInt("Parallel lanes 1-8 (same count on both servers)", probe.Lanes)
	}
	if m.Crypt() {
		tc.Padding = askInt("Random padding bytes 1-64", probe.Padding)
	}
	if (m.L4() && strings.HasPrefix(m.Name, "ws")) || m.Name == "stealth-ws" {
		tc.SNI = Ask("Host / SNI (Enter = peer IP)", "")
	}
	if role == "iran" && !tunnel.IPv6Only(m.Name) {
		Subtle("Ports users connect to on this server, sent to the kharej server.")
		Subtle("Example: 443, 8080, 2053=8443 (listen=target)")
		if noIface {
			Subtle("TCP and UDP; the target is a port on the kharej server's 127.0.0.1 (no TUN interface).")
		}
		tc.Ports = tunnel.ParsePorts(Ask("Forward ports (blank = none)", ""))
	}
	if noIface {
		askRealClientIP(&tc)
	}
	if ipv6CarrierRequired {
		switch ChooseOpt("IPv6 TCP Carrier Profile", []MenuOpt{
			{"TURBO", "8-stream BBR TCP carrier"},
			{"HYPER", "16-stream BBR TCP carrier"},
		}) {
		case 1:
			tc.Profile = catalog.ProfileTurbo
		case 2:
			tc.Profile = catalog.ProfileHyper
		default:
			return
		}
	} else if !askPerformanceProfile(&tc, m) {
		return
	}
	if !tc.Reverse && m.SupportsFRP && (tc.Profile == catalog.ProfileTurbo || tc.Profile == catalog.ProfileHyper) {
		tc.Carrier = true
		if tc.Port == 0 {
			carrierProbe := tc
			_ = tunnel.Normalize(&carrierProbe, nil)
			tc.Port = askInt("BBR TCP Carrier port ("+catalog.ProfileLabel(tc.Profile)+" mode)", carrierProbe.Port)
		}
	}
	if tc.SupportsStreamTLS() {
		askStreamTLS(&tc)
	}
	askTransportOptions(&tc)
	if !noIface {
		pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
		pathMTU, src := tunnel.ProbePathMTU(pctx, tc.LocalIP, tc.RemoteIP)
		pcancel()
		recMTU := tunnel.DefaultMTUForConfig(tc, m, pathMTU)
		switch src {
		case "path":
			Subtle(fmt.Sprintf("Measured Path MTU: %d B → recommended Tunnel MTU: %d", pathMTU, recMTU))
		case "interface":
			Subtle(fmt.Sprintf("Detected NIC MTU: %d B → recommended Tunnel MTU: %d", pathMTU, recMTU))
		default:
			Subtle(fmt.Sprintf("Recommended Tunnel MTU for %s: %d (1500 B path)", m.Name, recMTU))
		}
		tc.MTU = askInt("Tunnel MTU", recMTU)
	}
	askTunnelLimits(&tc)

	if err := tunnel.Create(st, &tc); err != nil {
		Err(err.Error())
		Pause()
		return
	}
	applyAndReport(tc)
	// A protected setup may need the listener's return link from either role.
	if role == "iran" || tc.StreamTLS {
		showLink(tc)
	}
	Pause()
}

func askRealClientIP(tc *catalog.TunnelConfig) {
	Subtle("Enable on both peers for new TCP connections. First configure the destination to accept PROXY v2 (Xray: acceptProxyProtocol). If only Kharej is enabled, updated peers send a LOCAL header without an address. Match both settings with v2.2.0.")
	tc.SendRealClientIP = Confirm("Send Real Client IP", tc.SendRealClientIP)
}

func askStreamTLS(tc *catalog.TunnelConfig) {
	if tc.Method == catalog.MethodHelios {
		tc.StreamTLS = true
		Subtle("Helios uses pinned TLS 1.3. Allow TCP on the tunnel port.")
		return
	}
	if tc.Method == catalog.MethodAtlas {
		tc.StreamTLS = true
		Subtle("Atlas uses pinned TLS 1.3. Allow both TCP and UDP on the tunnel port.")
		return
	}
	if tc.Method == catalog.MethodQUICDatagram {
		tc.StreamTLS = true
		Subtle("QUIC uses TLS 1.3 with the listener fingerprint from its setup link.")
		tc.QUICObfuscate = Confirm("Reduce fixed QUIC packet signatures (match on both peers)", tc.QUICObfuscate)
		if Confirm("Use BBR congestion control", tc.QUICCongestion == "bbr") {
			tc.QUICCongestion = "bbr"
		} else {
			tc.QUICCongestion = "reno"
		}
		return
	}
	tc.StreamTLS = Confirm("Stream encryption (end to end)", tc.StreamTLS)
	if !tc.StreamTLS {
		return
	}
	var sizeLabel string
	switch tc.Method {
	case "ws", "wsmux", "wss", "wssmux", "stealth-ws":
		Subtle("WebSocket payloads use authenticated encryption after the HTTP Upgrade. Optional padding adds bytes.")
		sizeLabel = "Maximum encrypted padding in bytes"
	default:
		Subtle("TCP uses TLS 1.3 with bounded early writes. A value of 0 disables early chunking.")
		sizeLabel = "Early TCP chunk variation"
	}
	tc.StreamPadding = askInt(fmt.Sprintf("%s (0-%d)", sizeLabel, streamtls.MaxPadding), tc.StreamPadding)
	Subtle("In loopback tests, optional jitter added 18–21 ms to the median first response. Zero disables jitter. ISP filtering was not measured.")
	tc.StreamJitterMS = askInt(fmt.Sprintf("Optional handshake jitter in ms (0-%d)", streamtls.MaxJitter/time.Millisecond), tc.StreamJitterMS)
	if tc.Method == "wss" || tc.Method == "wssmux" {
		tc.StreamEdge = Ask("WSS reverse proxy DNS host[:port] (blank = direct WSS)", tc.StreamEdge)
	}
}

func askTransportOptions(tc *catalog.TunnelConfig) {
	if tc.SupportsAdaptiveFEC() {
		if Confirm("Use adaptive forward error correction (match on both peers)", tc.FECMode == catalog.FECAdaptive) {
			tc.FECMode = catalog.FECAdaptive
		} else {
			tc.FECMode = ""
		}
	}
	if tc.Method == "faketcp" {
		tc.FakeTCPHandshake = Confirm("Use the FakeTCP handshake (match on both peers)", tc.FakeTCPHandshake)
		guard := Confirm("Enable the FakeTCP RST guard", tc.FakeTCPRSTGuard == nil || *tc.FakeTCPRSTGuard)
		tc.FakeTCPRSTGuard = &guard
	}
}

func askFloat(prompt string, def float64) float64 {
	defStr := "0"
	if def > 0 {
		defStr = strconv.FormatFloat(def, 'f', -1, 64)
	}
	for {
		raw := strings.TrimSpace(Ask(prompt, defStr))
		if raw == "" {
			return def
		}
		v, err := strconv.ParseFloat(raw, 64)
		if err == nil && v >= 0 {
			return v
		}
		Warn("Enter a non-negative number (e.g. 50 or 12.5).")
	}
}

func askPerformanceProfile(tc *catalog.TunnelConfig, m catalog.MethodSpec) bool {
	autoDesc := "Adaptive: ECO when idle, auto-boosts to TURBO/HYPER under load (Recommended)"
	ecoDesc := "Lowest CPU/RAM footprint · Standard speed (default for existing tunnels)"
	turboDesc := "Higher resources · High speed (more streams/pools & larger buffers)"
	hyperDesc := "Max CPU/RAM · Ultra speed (max streams/workers, huge buffers, SO_BUSY_POLL)"
	if !tc.Reverse && m.SupportsFRP {
		autoDesc = "Adaptive: raw kernel ECO when idle, scales txqueuelen live under load"
		ecoDesc = "Raw kernel tunnel · Lowest CPU/RAM, MikroTik-ready, standard speed"
		turboDesc = "8-Stream BBR TCP Carrier · Higher resources, high throughput"
		hyperDesc = "16-Stream BBR TCP Carrier · Max resources, ultra throughput + SO_BUSY_POLL"
	}
	switch ChooseOpt("Performance Profile (Speed / Resource Tier)", []MenuOpt{
		{"AUTO   (Adaptive)", autoDesc},
		{"ECO    (Standard)", ecoDesc},
		{"TURBO  (High Speed)", turboDesc},
		{"HYPER  (Ultra Speed)", hyperDesc},
	}) {
	case 1:
		tc.Profile = catalog.ProfileAuto
		return true
	case 2:
		tc.Profile = catalog.ProfileEco
		return true
	case 3:
		tc.Profile = catalog.ProfileTurbo
		return true
	case 4:
		tc.Profile = catalog.ProfileHyper
		return true
	default:
		return false
	}
}

func askTunnelLimits(tc *catalog.TunnelConfig) {
	switch ChooseOpt("Traffic Quota & Bandwidth Limits (optional)", []MenuOpt{
		{"None (Unlimited)", "no traffic volume cap and no speed limit"},
		{"Traffic Quota (GB)", "auto-stop tunnel when volume limit is reached"},
		{"Bandwidth Limit (Mbit/s)", "cap maximum transfer speed"},
		{"Both", "traffic volume quota + bandwidth speed limit"},
	}) {
	case 2:
		tc.QuotaGB = askFloat("Traffic quota in GB (e.g. 100)", 0)
		tc.RateMbps = 0
	case 3:
		tc.QuotaGB = 0
		tc.RateMbps = askInt("Bandwidth limit Mbit/s (e.g. 100)", 0)
	case 4:
		tc.QuotaGB = askFloat("Traffic quota in GB (e.g. 100)", 0)
		tc.RateMbps = askInt("Bandwidth limit Mbit/s (e.g. 100)", 0)
	default:
		tc.QuotaGB, tc.RateMbps = 0, 0
	}
}

func setupKharej() {
	Header()
	Title("Setup Kharej")
	raw := Ask("Paste the ctunnel:// link (blank = configure by hand)", "")
	if raw == "" {
		setupWizard("kharej")
		return
	}
	setupKharejLink(raw)
}

// setupKharejLink creates and starts the tunnel described by a ctunnel:// link.
func setupKharejLink(raw string) {
	if raw == "" {
		return
	}
	tc, err := catalog.DecodeSetupLink(raw)
	if err != nil {
		Err(err.Error())
		Pause()
		return
	}
	st, ok := loadStore()
	if !ok {
		return
	}
	KV("Method", tc.Method)
	KV("Peer", tc.RemoteIP)
	KV("This server", tc.LocalIP)
	KV("Index", strconv.Itoa(tc.Index))
	if tc.InterfaceLess() {
		KV("Tunnel port", strconv.Itoa(tc.Port))
		state := "Off"
		if tc.SendRealClientIP {
			if tc.Role == "iran" {
				state = "On (share client addresses with the opted-in Kharej peer)"
			} else {
				state = "On (public TCP services must accept PROXY v2)"
			}
		}
		KV("Send Real Client IP", state)
	} else {
		local, remote := tc.InnerIPs()
		KV(innerAddressLabel(tc), local+" -> "+remote)
	}
	if old, exists := st.Find(tc.Name); exists && old.RemoteIP != tc.RemoteIP {
		tc.Name = Ask("Name "+tc.Name+" is taken here, new local name", "")
	}
	reassignedIndex := false
	if !tc.InterfaceLess() {
		var conflict *catalog.TunnelConfig
		for i := range st.Tunnels {
			o := st.Tunnels[i]
			if o.Name == tc.Name && o.RemoteIP == tc.RemoteIP {
				continue
			}
			if o.Index == tc.Index || (tc.TunRemote4 != "" && o.TunRemote4 == tc.TunRemote4) {
				conflict = &st.Tunnels[i]
				break
			}
		}
		if conflict != nil {
			nextIdx := tunnel.NextIndex(st.Tunnels)
			Warn(fmt.Sprintf("Subnet index %d is already used here by %q (next free: %d).", tc.Index, conflict.Name, nextIdx))
			if Confirm(fmt.Sprintf("Switch this tunnel to a free index (default %d)?", nextIdx), true) {
				for {
					chosen := askInt("New subnet index (1-250)", nextIdx)
					if chosen < 1 || chosen > tunnel.MaxIndex {
						Warn(fmt.Sprintf("Index must be between 1 and %d.", tunnel.MaxIndex))
						continue
					}
					taken := false
					for _, o := range st.Tunnels {
						if o.Index == chosen {
							Warn(fmt.Sprintf("Index %d is already used by %q.", chosen, o.Name))
							taken = true
							break
						}
					}
					if taken {
						continue
					}
					tunnel.ReassignIndex(&tc, chosen)
					reassignedIndex = true
					break
				}
			}
		}
	}
	if !Confirm("Create and start this tunnel?", true) {
		return
	}
	live, err := tunnel.ImportForApply(st, &tc)
	if err != nil {
		Err(err.Error())
		Pause()
		return
	}
	if live {
		Ok("Real client IP setting saved.")
	} else {
		applyAndReport(tc)
	}
	if reassignedIndex {
		Warn(fmt.Sprintf("Index was changed to %d on this server — update the other server to index %d (Manage -> Edit -> Subnet Index) or apply this link there:", tc.Index, tc.Index))
		showLink(tc)
	} else if tc.StreamTLS && tunnel.IsPassivePeer(tc) {
		showLink(tc)
	}
	Pause()
}

func innerAddressLabel(tc catalog.TunnelConfig) string {
	if tunnel.IPv6Only(tc.Method) {
		return "Tunnel IPv6"
	}
	return "Tunnel IPv4"
}

// PrintTunnelConnected prints a modern rounded-box colored status card once a tunnel starts.
func PrintTunnelConnected(tc catalog.TunnelConfig) {
	const boxW = 60
	bar := strings.Repeat("─", boxW)
	prof := tunnel.DisplayProfile(tc)
	mode := "DIRECT"
	if tc.Reverse {
		mode = "REVERSE"
	}
	profColor := White
	switch tunnel.LiveProfile(tc) {
	case catalog.ProfileTurbo:
		profColor = BGreen
	case catalog.ProfileHyper:
		profColor = BYellow
	}
	if catalog.EffectiveProfile(tc) == catalog.ProfileAuto && tunnel.LiveProfile(tc) == catalog.ProfileEco {
		profColor = BCyan
	}
	unit := tunnel.Unit(tc)
	row := func(icon, label, val string) {
		fmt.Printf(" %s│%s  %s%s%s %s%-13s%s %s\n", BCyan, Reset, BCyan, icon, Reset, Gray, label, Reset, val)
	}

	fmt.Printf("\n %s╭%s╮%s\n", BCyan, bar, Reset)
	status := tunnel.GetStatus(tc)
	heading, color := "Service "+status.Service, BYellow
	if status.Service == "active" {
		heading = "Service active, awaiting peer verification"
		if tunnel.VerifiedPeer(tc, status) {
			heading, color = "Connected", BGreen
		}
	}
	fmt.Printf(" %s│%s  %s%sC-TUNNEL%s   %s%s%s\n", BCyan, Reset, Bold, White, Reset, color, heading, Reset)
	fmt.Printf(" %s├%s┤%s\n", BCyan, bar, Reset)

	row("◆", "Tunnel", fmt.Sprintf("%s%s%s%s  %s[%s · %s]%s", Bold, White, tc.Name, Reset, BYellow, strings.ToUpper(tc.Role), mode, Reset))
	row("◆", "Protocol", fmt.Sprintf("%s%s%s%s", Bold, BCyan, methodLabel(tc), Reset))
	if status.AtlasPath != "" {
		row("◆", "Atlas transport", fmt.Sprintf("%s · %d switches", strings.ToUpper(status.AtlasPath), status.AtlasSwitches))
	}
	if resources := atlasResources(status); resources != "" {
		row("◆", "Atlas resources", resources)
	}
	row("◆", "Profile", fmt.Sprintf("%s%s%s%s", Bold, profColor, prof, Reset))
	if tc.RemoteIP != "" {
		row("◆", "Peer Server", fmt.Sprintf("%s%s%s", White, tc.RemoteIP, Reset))
	}
	local, remote := tc.InnerIPs()
	if tc.InterfaceLess() {
		row("◆", "Tunnel Port", fmt.Sprintf("%s%d%s  %s(0-interface)%s", White, tc.Port, Reset, Gray, Reset))
	} else if local != "" {
		row("◆", innerAddressLabel(tc), fmt.Sprintf("%s%s%s %s⇄%s %s%s%s", White, local, Reset, BGreen, Reset, White, remote, Reset))
	}
	row("◆", "Service", fmt.Sprintf("%s%s%s  %s", White, unit, Reset, status.Service))
	if len(tc.Ports) > 0 {
		for _, p := range tc.Ports {
			src, dst, _ := strings.Cut(p, "=")
			if dst == "" {
				dst = src
			}
			if tc.InterfaceLess() {
				row("↳", "Forward", fmt.Sprintf("%s:%s%s %s→%s %s127.0.0.1:%s%s", White, src, Reset, BGreen, Reset, White, dst, Reset))
			} else {
				row("↳", "Forward", fmt.Sprintf("%s:%s%s %s→%s %s%s%s", White, src, Reset, BGreen, Reset, White, net.JoinHostPort(remote, dst), Reset))
			}
		}
	}

	fmt.Printf(" %s├%s┤%s\n", BCyan, bar, Reset)
	fmt.Printf(" %s│%s  %s▸ Menu  :%s %ssudo ctunnel%s    %s▸ Status :%s %sctunnel status%s\n",
		BCyan, Reset, Gray, Reset, White, Reset, Gray, Reset, White, Reset)
	fmt.Printf(" %s│%s  %s▸ Logs  :%s %sjournalctl -u %s -f%s\n",
		BCyan, Reset, Gray, Reset, White, unit, Reset)
	fmt.Printf(" %s╰%s╯%s\n\n", BCyan, bar, Reset)

	if tc.InterfaceLess() && tc.Role == "iran" && len(tc.Ports) == 0 {
		Warn("No forwarded ports set — add ports in Manage -> Edit -> Forwarded Ports so user traffic can pass.")
	}
}

func applyAndReport(tc catalog.TunnelConfig) {
	if err := tunnel.Apply(tc); err != nil {
		if errors.Is(err, tunnel.ErrStreamPeerIdentityRequired) {
			Warn("Saved. " + err.Error())
			return
		}
		Err("Saved, but starting failed: " + err.Error())
		Subtle("Details: journalctl -u " + tunnel.Unit(tc) + " -n 30")
		return
	}
	PrintTunnelConnected(tc)
}

func showLink(tc catalog.TunnelConfig) {
	link, _ := catalog.EncodeSetupLink(tc)
	cmd := catalog.OneLineInstallCommand(link)
	Title("Setup Command For The Other Server")
	if cmd != "" {
		Subtle("One-line install + connect (fresh or existing server — installs from GitHub & starts the tunnel):")
		fmt.Printf("\n   %s%s%s\n", Bold+Green, cmd, Reset)
	}
	Subtle("\nOr if C-Tunnel is already installed (ctunnel -> Setup Kharej):")
	fmt.Printf("\n   %s%s%s\n", Bold+White, link, Reset)
	fmt.Printf("\n   Secret token: %s%s%s\n", Bold+White, tc.Token, Reset)
	Subtle("A server without this token cannot join the tunnel.")
	if mk := tunnel.MikroTik(tc); mk != "" {
		Title("If The Other Side Is MikroTik (RouterOS 7)")
		fmt.Printf("%s%s%s\n", Gray, mk, Reset)
	}
}

// ─── Tunnels ─────────────────────────────────────────────────────────────────

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func stateLabel(s tunnel.Status) string {
	switch {
	case s.Up():
		return "up"
	case s.Service == "active":
		return "awaiting peer"
	default:
		return s.Service
	}
}

func printStatusTable(st *catalog.Store) {
	statuses := tunnel.DisplayStatuses(st.Tunnels)
	entries := BuildTunnelEntries(st.Tunnels, statuses)
	groups := GroupTunnels(entries)

	Info(TunnelSummaryLine(entries))
	fmt.Println()
	fmt.Printf(" %s%-12s %-15s %-13s %-6s %-18s %-10s %s%s\n", Bold+White,
		"NAME", "METHOD", "PROFILE", "ROLE", "ENDPOINT / PORTS", "STATE", "RX / TX", Reset)
	Rule()
	for _, g := range groups {
		fmt.Printf("\n %s── %s %s(%d/%d up)%s\n", Bold+Red, strings.ToUpper(g.Category.Title), Gray, g.UpCount, len(g.Items), Reset)
		for _, e := range g.Items {
			t := e.Tunnel
			s := e.Status
			gear := tunnel.DisplayProfile(t)
			fmt.Printf(" %-12s %-15s %-13s %-6s %-18s %s  %s / %s\n",
				t.Name, e.Method, gear, t.Role, tunnelEndpointHint(t), statusBadge(s),
				humanBytes(s.RxBytes), humanBytes(s.TxBytes))
			if resources := atlasResources(s); resources != "" {
				fmt.Printf("   %s%s%s\n", Gray, resources, Reset)
			}
		}
	}
}

func atlasResources(status tunnel.Status) string {
	var parts []string
	if status.AtlasBufferLimit > 0 {
		parts = append(parts, fmt.Sprintf("Atlas TCP buffer %s / %s (peak %s) · Backpressure %d · UDP queued %s",
			humanBytes(status.AtlasBufferBytes), humanBytes(status.AtlasBufferLimit), humanBytes(status.AtlasBufferPeak),
			status.AtlasBackpressure, humanBytes(status.AtlasUDPQueuedBytes)))
	}
	if status.AtlasMemoryLimit > 0 {
		parts = append(parts, "Go memory target "+humanBytes(status.AtlasMemoryLimit))
	}
	return strings.Join(parts, " · ")
}

func methodLabel(t catalog.TunnelConfig) string {
	return health.MethodLabel(t)
}

// ConnectionTestScreen finds out which methods pass between two servers and how fast.
func ConnectionTestScreen() {
	Header()
	switch ChooseOpt("Connection Test", []MenuOpt{
		{"Iran", "start, get a link"},
		{"Kharej", "paste the link, run"},
		{"Speed test", "to any IP"},
	}) {
	case 1:
		connTestIran()
	case 2:
		connTestKharej(Ask("Link from iran", ""))
	case 3:
		speedTestScreen()
	}
}

func connTestIran() {
	Header()
	Title("Connection Test — Iran")
	host := Ask("This server's public IPv4 or IPv6", publicIP(false))
	udpPort, tcpPort, l4Port := conntest.PortsFor(host)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	r, err := conntest.ServeHost(ctx, host, udpPort, conntest.NewToken())
	if err != nil {
		Err(err.Error())
		Pause()
		return
	}
	r.SetL4Port(l4Port)
	link := r.TestLink(host, tcpPort)
	_, stop, err := r.StartTCP(conntest.BindAddress(host, link.TCPPort))
	if err != nil {
		Err(err.Error())
		Pause()
		return
	}
	defer stop()

	Ok(fmt.Sprintf("Ready · UDP %d · TCP %d · layer 4 TCP+UDP %d · IP %v", link.UDPPort, link.TCPPort, link.L4Port, r.RawOpen))
	Subtle("On kharej: ctunnel → 0 → Kharej, and paste:")
	fmt.Printf("\n   %s%s%s\n\n", Bold+White, conntest.EncodeLink(link), Reset)
	Subtle("Live results show here. Enter = stop.")
	attachResponderUI(r, host)
	_, _ = reader.ReadString('\n')
}

func attachResponderUI(r *conntest.Responder, title string) {
	board := conntest.NewBoard(os.Stdout, title)
	r.SetCallbacks(
		func(rows []conntest.Result) {
			board.Update(rows)
		},
		func(rep conntest.Report) {
			board.Clear()
			peer := rep.Peer
			if peer == "" {
				peer = title
			}
			fmt.Print(conntest.Verdict(peer, rep.Rows))
			fmt.Println()
			fmt.Print(rep.Best.String())
		},
	)
}

// RunConnTest runs the kharej side and prints the live board, the verdict and the
// best settings; shared by the menu and the CLI.
func RunConnTest(raw string, only []string) error {
	link, err := conntest.DecodeLink(raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	board := conntest.NewBoard(os.Stdout, link.Host)
	rows, err := conntest.RunOnly(ctx, link, board.Update, only)
	if err != nil {
		return err
	}
	board.Clear()
	fmt.Print(conntest.Verdict(link.Host, rows))

	best := conntest.BestSettings(rows, conntest.PathMTU(ctx, link))
	conntest.SendReport(ctx, link, rows, best)
	fmt.Println()
	fmt.Print(best.String())
	return nil
}

func connTestKharej(raw string) {
	if raw == "" {
		return
	}
	Header()
	var only []string
	switch ChooseOpt("Test which methods", []MenuOpt{
		{"All Methods", "test every supported connection test method"},
		{"Select Methods", "choose methods interactively or by group"},
	}) {
	case 0:
		return
	case 2:
		var ok bool
		only, ok = selectTestMethods()
		if !ok || len(only) == 0 {
			return
		}
	}
	Header()
	if err := RunConnTest(raw, only); err != nil {
		Err(err.Error())
	}
	Pause()
}

type testMethodFamily struct {
	code string
	fam  catalog.Family
	name string
}

var testMethodFamilies = []testMethodFamily{
	{"F1", catalog.FamilyReverseL4, "Layer 4"},
	{"F6", originalsFamily, "C-Tunnel Originals / Core Engines"},
	{"F2", catalog.FamilyGaming, "C-Tunnel Originals / Gaming"},
	{"F3", catalog.FamilyStealth, "Stealth"},
	{"F4", catalog.FamilyKernelL3, "L3 Kernel"},
	{"F5", catalog.FamilyKernelL2, "L2 Kernel"},
}

// selectTestMethods presents an interactive multi-select menu so the user can
// toggle individual methods, select whole families, or enter comma-separated names.
func selectTestMethods() ([]string, bool) {
	selected := map[string]bool{}
	var all []catalog.MethodSpec
	for _, m := range catalog.Methods {
		if !m.Legacy && !m.IPv6Underlay {
			all = append(all, m)
		}
	}
	for {
		Header()
		Title("Select Methods To Test")
		Subtle("Enter numbers to toggle (e.g. 1,3,5), F1-F6 for a whole family, A=all, N=none, or type method names.")
		Subtle("QUIC DATAGRAM also accepts quicgram. Press Enter to start (0 = cancel).\n")

		families := testMethodFamilies
		for _, fg := range families {
			var members []int
			selCount := 0
			for i, m := range all {
				if testFamily(m) == fg.fam {
					members = append(members, i)
					if selected[m.Name] {
						selCount++
					}
				}
			}
			if len(members) == 0 {
				continue
			}
			fmt.Printf("  %s── [%s] %s %s(%d/%d selected)%s\n", Bold+Red, fg.code, strings.ToUpper(fg.name), Gray, selCount, len(members), Reset)
			for col, idx := range members {
				m := all[idx]
				mark := Gray + "[ ]" + Reset
				if selected[m.Name] {
					mark = Green + "[✓]" + Reset
				}
				fmt.Printf("  %s %2d) %-15s", mark, idx+1, m.Name)
				if col%3 == 2 || col == len(members)-1 {
					fmt.Println()
				} else {
					fmt.Print(" ")
				}
			}
			fmt.Println()
		}
		var picked []string
		for _, m := range all {
			if selected[m.Name] {
				picked = append(picked, m.Name)
			}
		}
		fmt.Println()
		if len(picked) > 0 {
			Ok(fmt.Sprintf("Selected (%d): %s", len(picked), strings.Join(picked, ", ")))
		} else {
			Subtle("No methods selected yet.")
		}
		in := strings.TrimSpace(Ask("Toggle [1-"+strconv.Itoa(len(all))+", F1-F5, A, N] or Enter to run", ""))
		if in == "0" {
			return nil, false
		}
		if in == "" {
			if len(picked) == 0 {
				Warn("Select at least one method first.")
				Pause()
				continue
			}
			return picked, true
		}
		for _, tok := range SplitMethods(in) {
			u := strings.ToUpper(tok)
			switch u {
			case "A", "ALL":
				for _, m := range all {
					selected[m.Name] = true
				}
				continue
			case "N", "NONE", "CLEAR":
				selected = map[string]bool{}
				continue
			}
			matchedFam := false
			for _, fg := range families {
				if u == fg.code {
					matchedFam = true
					anyOff := false
					for _, m := range all {
						if testFamily(m) == fg.fam && !selected[m.Name] {
							anyOff = true
							break
						}
					}
					for _, m := range all {
						if testFamily(m) == fg.fam {
							selected[m.Name] = anyOff
						}
					}
				}
			}
			if matchedFam {
				continue
			}
			if idx, err := strconv.Atoi(tok); err == nil && idx >= 1 && idx <= len(all) {
				name := all[idx-1].Name
				selected[name] = !selected[name]
				continue
			}
			if m, ok := catalog.LookupMethod(tok); ok && !m.Legacy && !m.IPv6Underlay {
				selected[m.Name] = !selected[m.Name]
			}
		}
	}
}

func speedTestScreen() {
	Header()
	switch ChooseOpt("Speed Test", []MenuOpt{
		{"Run test", "to a server that runs the responder"},
		{"Start responder", "let the other server test against this one"},
	}) {
	case 1:
		host := Ask("Target IP (a public IP, or a tunnel IP like 10.77.1.2)", "")
		if host == "" {
			return
		}
		port := askInt("Responder port", speedtest.DefaultSpeedPort)
		Info("Testing (about 10 seconds)...")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r := speedtest.Run(ctx, net.JoinHostPort(host, strconv.Itoa(port)), 20)
		Title("Results")
		fmt.Print(speedtest.Format(r))
		Pause()
	case 2:
		port := askInt("Listen port (TCP, open it in the firewall)", speedtest.DefaultSpeedPort)
		addr, stop, err := speedtest.StartServer(fmt.Sprintf(":%d", port))
		if err != nil {
			Err(err.Error())
			Pause()
			return
		}
		defer stop()
		Ok("Responder listening on " + addr + ". Run the test from the other server now.")
		Info("Press Enter to stop.")
		_, _ = reader.ReadString('\n')
	}
}

// ─── Web panel ───────────────────────────────────────────────────────────────

func webPanelMenu() {
	for {
		st, ok := loadStore()
		if !ok {
			return
		}
		Header()
		Title("Web Panel")
		state, _ := tunnel.Run("systemctl", "is-active", "ctunnel-panel.service")
		address, err := webpanel.PanelURL(st.Dir, detectIP("udp4", "8.8.8.8:80"), st.PanelPort)
		if err != nil {
			Err(err.Error())
			return
		}
		KV("Address", address)
		KV("Login code", st.PanelCode)
		KV("Service", state)
		Subtle("HTTP by default. Configure a domain and valid custom certificate in panel settings to enable HTTPS.")
		switch ChooseOpt("Web Panel", []MenuOpt{
			{"Start / restart", "choose port, run in the background and at boot"},
			{"Stop", "stop and disable"},
			{"Change port", strconv.Itoa(st.PanelPort)},
			{"New login code", "logs out every browser"},
		}) {
		case 0:
			return
		case 1:
			if v := askInt("Web panel port", st.PanelPort); v > 0 && v < 65536 {
				st.PanelPort = v
				_ = st.Save()
			}
			reportErr(systemctlRun("enable", "ctunnel-panel.service"), systemctlRun("restart", "ctunnel-panel.service"))
		case 2:
			reportErr(systemctlRun("disable", "--now", "ctunnel-panel.service"))
		case 3:
			if v := askInt("New port", st.PanelPort); v > 0 && v < 65536 {
				st.PanelPort = v
				reportErr(st.Save(), systemctlRun("try-restart", "ctunnel-panel.service"))
			}
		case 4:
			st.PanelCode = catalog.GeneratePanelCode()
			reportErr(st.Save(), systemctlRun("try-restart", "ctunnel-panel.service"))
		}
	}
}

func systemctlRun(args ...string) error {
	out, err := tunnel.Run("systemctl", args...)
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), out)
	}
	return nil
}

func reportErr(errs ...error) {
	for _, err := range errs {
		if err != nil {
			Err(err.Error())
			Pause()
			return
		}
	}
	Ok("Done.")
	time.Sleep(600 * time.Millisecond)
}

// ─── Optimize, backup, update, uninstall ────────────────────────────────────

func optimizeScreen() {
	Header()
	Title("Optimize")
	Subtle("Writes /etc/sysctl.d/99-ctunnel.conf: BBR + fq, 64 MB socket buffers,")
	Subtle("IPv4/IPv6 forwarding, ECMP hashing, loose rp_filter, larger conntrack.")
	fmt.Println()
	if Confirm("Apply now?", true) {
		if err := tunnel.Optimize(); err != nil {
			Err(err.Error())
		} else {
			Ok("Applied.")
		}
	}
	Pause()
}

const backupFile = "/root/ctunnel-backup.json"

func backupRestoreMenu() {
	Header()
	switch ChooseOpt("Backup & Restore", []MenuOpt{
		{"Create backup", backupFile + " (tunnels, secrets, quotas & traffic)"},
		{"Restore backup", "restore tunnels and cumulative traffic from JSON"},
	}) {
	case 1:
		raw, bk, err := tunnel.CreateBackup(StoreDir)
		if err != nil {
			Err(err.Error())
			break
		}
		if err := os.WriteFile(backupFile, raw, 0o600); err != nil {
			Err(err.Error())
		} else {
			Ok(fmt.Sprintf("Saved %d tunnel(s) + %s total traffic to %s",
				len(bk.Tunnels), humanBytes(bk.Total.RxBytes+bk.Total.TxBytes), backupFile))
		}
	case 2:
		path := Ask("Backup file", backupFile)
		b, err := os.ReadFile(path)
		if err != nil {
			Err(err.Error())
			break
		}
		raw, legacy, err := restoreArchive(b)
		if err != nil {
			Err(err.Error())
			break
		}
		overwrite := Confirm("Overwrite existing tunnels with the same name", false)
		res, err := tunnel.RestoreBackup(StoreDir, raw, overwrite)
		if err != nil {
			Err("Restore failed: " + err.Error())
			break
		}
		Ok(fmt.Sprintf("Created: %d · Overwritten: %d · Skipped: %d · Failed: %d",
			len(res.Created), len(res.Overwritten), len(res.Skipped), len(res.Failed)))
		Info(fmt.Sprintf("Restored Traffic: %s · Server Cumulative Total: %s",
			humanBytes(res.RestoredRx+res.RestoredTx), humanBytes(res.TotalCumRx+res.TotalCumTx)))
		for _, warning := range res.Warnings {
			Warn(warning)
		}
		for _, f := range res.Failed {
			Err("  " + f)
		}
		if legacy != nil && legacy.PanelCode != "" && len(res.Failed) == 0 &&
			Confirm("Restore the former panel login, port, and update source", false) {
			st, ok := loadStore()
			if !ok {
				return
			}
			st.PanelCode = legacy.PanelCode
			if legacy.PanelPort != 0 {
				st.PanelPort = legacy.PanelPort
			}
			if legacy.GitHubRepo != "" {
				st.GitHubRepo = legacy.GitHubRepo
			}
			if err := st.Save(); err != nil {
				Err("Could not save former panel settings: " + err.Error())
			}
		}
	default:
		return
	}
	Pause()
}

// restoreArchive converts an old state.json backup to the portable format.
func restoreArchive(raw []byte) ([]byte, *catalog.Store, error) {
	if _, err := tunnel.ParseBackup(raw); err == nil {
		return raw, nil, nil
	} else if len(raw) > tunnel.MaxBackupBytes {
		return nil, nil, err
	}
	var saved catalog.Store
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&saved); err != nil {
		return nil, nil, fmt.Errorf("not a C-Tunnel backup: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF || saved.Tunnels == nil {
		return nil, nil, errors.New("not a C-Tunnel backup: expected a state.json object with a tunnel list")
	}
	if saved.PanelPort < 0 || saved.PanelPort > 65535 {
		return nil, nil, errors.New("invalid panel port in state.json backup")
	}
	names := make(map[string]bool, len(saved.Tunnels))
	for _, tc := range saved.Tunnels {
		name := tunnel.SanitizeName(tc.Name)
		if name == "" {
			return nil, nil, errors.New("state.json backup contains a tunnel without a name")
		}
		if names[name] {
			return nil, nil, fmt.Errorf("duplicate tunnel name %q in state.json backup", name)
		}
		names[name] = true
		if err := tunnel.Normalize(&tc, nil); err != nil {
			return nil, nil, fmt.Errorf("invalid tunnel %q in state.json backup: %w", tc.Name, err)
		}
	}
	converted, err := json.Marshal(tunnel.BackupFile{
		Format:   tunnel.BackupFormatV1,
		Tunnels:  saved.Tunnels,
		Archived: tunnel.TrafficEntry{RxBytes: saved.ArchivedRx, TxBytes: saved.ArchivedTx},
	})
	return converted, &saved, err
}

func tunnelNames(st *catalog.Store) []string {
	var names []string
	for _, t := range st.Tunnels {
		names = append(names, t.Name)
	}
	return names
}

func updateMenu() {
	st, ok := loadStore()
	if !ok {
		return
	}
	repo := strings.TrimRight(st.GitHubRepo, "/")
	Header()
	Title("Update")
	KV("Installed", version.Version)
	KV("Repository", repo)
	if v := latestVersion(repo); v != "" {
		KV("Latest on GitHub", v)
	}
	switch ChooseOpt("Update", []MenuOpt{
		{"Update now", "install the latest GitHub release"},
		{"Change repository", "use another GitHub repository"},
	}) {
	case 1:
		slug := strings.TrimPrefix(repo, "https://github.com/")
		// The slug goes into a shell command: refuse anything but owner/name.
		if !repoSlugRe.MatchString(slug) {
			Err("The repository must be https://github.com/owner/name; change it first")
			return
		}
		installer := "https://raw.githubusercontent.com/" + slug + "/main/install.sh"
		Info("Installing the latest release (every file is SHA-256 checked)")
		script := fmt.Sprintf(`set -e; f=$(mktemp); curl -fsSL --connect-timeout 15 %q -o "$f"; CTUNNEL_NO_MENU=1 CTUNNEL_REPO=%q bash "$f"; rm -f "$f"`, installer, slug)
		cmd := exec.Command("bash", "-c", script)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			Err("Update failed; the installed version is unchanged: " + err.Error())
		} else {
			Ok("Updated. Launching the new version...")
			re := exec.Command("/usr/local/bin/ctunnel")
			re.Stdin, re.Stdout, re.Stderr = os.Stdin, os.Stdout, os.Stderr
			_ = re.Run()
			os.Exit(0)
		}
	case 2:
		if r := strings.TrimRight(Ask("GitHub repository URL", repo), "/"); strings.HasPrefix(r, "https://github.com/") && repoSlugRe.MatchString(strings.TrimPrefix(r, "https://github.com/")) {
			st.GitHubRepo = r
			reportErr(st.Save())
			return
		}
		Err("Must start with https://github.com/")
	default:
		return
	}
	Pause()
}

func latestVersion(repo string) string {
	api := "https://api.github.com/repos/" + strings.TrimPrefix(repo, "https://github.com/") + "/releases/latest"
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Get(api)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&rel) != nil {
		return ""
	}
	return rel.TagName
}

func uninstallScreen() {
	Header()
	Title("Uninstall")
	Warn("Stops and deletes every tunnel, the web panel and all C-Tunnel files.")
	if !Confirm("Uninstall C-Tunnel?", false) {
		return
	}
	if st, err := catalog.LoadStore(StoreDir); err == nil {
		for _, name := range tunnelNames(st) {
			_ = tunnel.Remove(st, name)
		}
	}
	_ = systemctlRun("disable", "--now", "ctunnel-panel.service")
	_ = systemctlRun("disable", "--now", "ctunnel-agent.service")
	localproxy.Remove()
	_ = schedule.SetAutoRefresh(0)
	for _, p := range []string{
		StoreDir, "/etc/sysctl.d/99-ctunnel.conf", "/usr/local/lib/ctunnel",
		"/etc/systemd/system/ctunnel@.service", "/etc/systemd/system/ctunnel-engine@.service",
		"/etc/systemd/system/ctunnel-panel.service", "/etc/systemd/system/ctunnel-agent.service",
		"/usr/local/bin/ctunnel-engine", "/usr/local/bin/c-tunnel", "/usr/local/bin/ctunnel",
	} {
		_ = os.RemoveAll(p)
	}
	_ = systemctlRun("daemon-reload")
	Ok("C-Tunnel removed.")
	os.Exit(0)
}

func detectIP(network, probe string) string {
	conn, err := net.DialTimeout(network, probe, 800*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if a, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}

func publicIP(v6 bool) string {
	Info("Finding This Server's Public IP...")
	if v6 {
		if ip := hostip.Public6(); ip != "" {
			return ip
		}
		return detectIP("udp6", "[2001:4860:4860::8888]:80")
	}
	if ip := hostip.Public4(); ip != "" {
		return ip
	}
	return hostip.Local4()
}

func bindIP() string {
	Info("Finding This Server's Public IP...")
	if ip := hostip.Bind4(); ip != "" {
		return ip
	}
	return detectIP("udp4", "8.8.8.8:80")
}

// StatusTable prints the tunnel table for `ctunnel status`.
func StatusTable() {
	st, err := catalog.LoadStore(StoreDir)
	if err != nil {
		Err(err.Error())
		return
	}
	if len(st.Tunnels) == 0 {
		Info("No tunnels configured.")
		return
	}
	printStatusTable(st)
}

// ConnTestServer runs the iran side of the connection test until interrupted.
func ConnTestServer(host string) {
	if host == "" {
		host = detectIP("udp4", "8.8.8.8:80")
	}
	udpPort, tcpPort, l4Port := conntest.PortsFor(host)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	r, err := conntest.ServeHost(ctx, host, udpPort, conntest.NewToken())
	if err != nil {
		Err(err.Error())
		os.Exit(1)
	}
	r.SetL4Port(l4Port)
	link := r.TestLink(host, tcpPort)
	_, stop, err := r.StartTCP(conntest.BindAddress(host, link.TCPPort))
	if err != nil {
		cancel()
		<-r.Done()
		Err(err.Error())
		os.Exit(1)
	}
	fmt.Printf("responder ready: UDP %d, TCP %d, layer 4 TCP+UDP %d, IP protocols %v\n", link.UDPPort, link.TCPPort, link.L4Port, r.RawOpen)
	fmt.Printf("on the kharej server run:\n  sudo ctunnel conntest '%s'\n\n", conntest.EncodeLink(link))
	attachResponderUI(r, host)
	<-r.Done()
	stop()
}

// SplitMethods reads a comma- or space-separated list of method names.
func SplitMethods(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, strings.ToLower(strings.TrimSpace(f)))
	}
	return out
}

// repoSlugRe is a GitHub owner/name, the only repository form an update runs.
var repoSlugRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
