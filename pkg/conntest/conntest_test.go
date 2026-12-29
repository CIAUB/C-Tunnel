package conntest

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/speedtest"
)

func TestLinkRoundTrip(t *testing.T) {
	l := Link{Host: "198.51.100.1", UDPPort: 7712, TCPPort: 7711, TokenHex: NewToken()}
	got, err := DecodeLink(EncodeLink(l))
	if err != nil || got != l {
		t.Fatalf("DecodeLink = %+v, %v", got, err)
	}
	if _, err := DecodeLink("ctunnel://abc"); err == nil {
		t.Fatal("setup link accepted as test link")
	}
}

func TestEveryActiveIPv4MethodHasAProbeAndLegacyExcluded(t *testing.T) {
	have := map[string]bool{}
	for _, p := range probes() {
		have[p.method] = true
		if m, ok := catalog.LookupMethod(p.method); !ok || m.Legacy {
			t.Fatalf("legacy or unknown method %q leaked into probes()", p.method)
		}
		if len(p.header()) == 0 && p.method != "" {
			t.Fatalf("%s: empty header", p.method)
		}
	}
	for _, m := range catalog.Methods {
		if m.Legacy {
			if have[m.Name] {
				t.Errorf("legacy method %s should not have a probe", m.Name)
			}
			continue
		}
		if !m.IPv6Underlay && !m.L4() && !m.StreamStealth() && !have[m.Name] {
			t.Errorf("no probe for active method %s", m.Name)
		}
	}
	rows, _, _ := newRows(probes(), func(int) bool { return true })
	for _, r := range rows {
		if strings.HasPrefix(r.Method, "turbo+") {
			t.Fatalf("separate turbo+ row should not exist: %+v", r)
		}
		base := stripMethodPrefix(r.Method)
		m, ok := catalog.LookupMethod(base)
		if !ok || m.Legacy {
			t.Fatalf("legacy/unknown method in newRows: %+v", r)
		}
		if strings.HasPrefix(r.Method, "frp+") && !m.SupportsFRP {
			t.Fatalf("non-SupportsFRP method has frp+ row: %+v", r)
		}
	}
	if err := CheckOnly([]string{"wg-stealth"}); err == nil {
		t.Fatal("CheckOnly accepted legacy method wg-stealth")
	}
	if err := CheckOnly([]string{"wireguard", "game-udp", "stealth-tcp", "stealth-ws", "ws", "wsmux", "wss", "wssmux"}); err != nil {
		t.Fatalf("CheckOnly rejected active methods: %v", err)
	}
}

func TestRecommendPicksFastestTotal(t *testing.T) {
	r := []Result{
		{Method: "gre", Sent: 10, Received: 0},
		{Method: "game-udp", Sent: 10, Received: 10, DownMbps: 300, UpMbps: 100},
		{Method: "wireguard", Sent: 10, Received: 10, DownMbps: 250, UpMbps: 200},
	}
	if m, _ := Recommend(r); m != "wireguard" {
		t.Fatalf("got %s, want wireguard (450 > 400 Mbps total)", m)
	}
	v := Verdict("x", r)
	if strings.Index(v, "wireguard") > strings.Index(v, "game-udp") || !strings.Contains(v, "blocked: gre") {
		t.Fatal("fastest method is not listed first")
	}
	lossy := []Result{{Method: "gre", Sent: 10, Received: 6}, {Method: "game-fec", Sent: 10, Received: 7, DownMbps: 3, UpMbps: 2}}
	if m, _ := Recommend(lossy); m != "game-fec" {
		t.Fatalf("lossy path: got %s", m)
	}
	if best := BestSettings(lossy, 1500); best.Method != "game-fec" || strings.Contains(best.String(), "rudp-fec") {
		t.Errorf("wrong fallback: %s", best.String())
	}
	lossy[0].UpMbps, lossy[0].DownMbps = 10, 20
	if text := BestSettings(lossy[:1], 1500).String(); !strings.Contains(text, "game-fec") || strings.Contains(text, "rudp-fec") {
		t.Errorf("wrong loss hint: %s", text)
	}
	if m, _ := Recommend([]Result{{Method: "gre", Sent: 10}}); m != "" {
		t.Fatal("nothing passed but a method was recommended")
	}
}

func TestIranResponderReceivesFinalReportFromKharej(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tok := NewToken()
	r, err := Serve(ctx, 0, tok)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(r.UDPAddr)
	var udpPort int
	if ua, err := net.ResolveUDPAddr("udp4", "127.0.0.1:"+portStr); err == nil {
		udpPort = ua.Port
	}

	repCh := make(chan Report, 1)
	r.SetCallbacks(nil, func(rep Report) {
		select {
		case repCh <- rep:
		default:
		}
	})

	rows := []Result{{Method: "game-udp", Family: "Gaming", Sent: 10, Received: 10, DownMbps: 420, UpMbps: 380}}
	best := BestSettings(rows, 1500)
	SendReport(ctx, Link{Host: "127.0.0.1", UDPPort: udpPort, TokenHex: tok}, rows, best)

	select {
	case rep := <-repCh:
		if len(rep.Rows) != 1 || rep.Rows[0].Method != "game-udp" || rep.Best.Method != "game-udp" {
			t.Fatalf("unexpected report received on Iran responder: %+v", rep)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for Iran responder to receive final report")
	}
}

func TestIranSideGetsSpeedsAndReport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	l := Link{Host: "127.0.0.1", UDPPort: 0, TokenHex: NewToken()}
	tcpAddr, stopTCP, err := speedtest.StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stopTCP()
	_, tport, _ := net.SplitHostPort(tcpAddr)
	l.TCPPort = atoi(tport)
	resp, err := Serve(ctx, 0, l.TokenHex)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(resp.UDPAddr)
	l.UDPPort = atoi(port)
	var iranRows []Result
	var iranMu sync.Mutex
	got := make(chan Report, 1)
	resp.SetCallbacks(func(r []Result) { iranMu.Lock(); iranRows = r; iranMu.Unlock() }, func(r Report) { got <- r })
	rows, err := Run(ctx, l, nil)
	if err != nil {
		t.Fatal(err)
	}
	SendReport(ctx, l, rows, BestSettings(rows, 1500))
	select {
	case rep := <-got:
		if len(rep.Rows) != len(rows) {
			t.Fatalf("report has %d rows, want %d", len(rep.Rows), len(rows))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("iran never got the report")
	}
	time.Sleep(200 * time.Millisecond)
	iranMu.Lock()
	snapshot := append([]Result(nil), iranRows...)
	iranMu.Unlock()
	for _, r := range snapshot {
		if r.Method == "game-udp" && (r.DownMbps <= 0 || r.UpMbps <= 0) {
			t.Fatalf("iran board has no speed for game-udp: %+v", r)
		}
	}
	seen := map[string]Result{}
	for _, r := range rows {
		seen[r.Method] = r
	}
	for _, m := range []string{"game-udp", "gre", "wireguard", "stealth-tcp"} {
		r := seen[m]
		if r.Skipped != "" {
			continue // raw protocols (gre) need root; CI runs without it
		}
		if r.Mode != "DIRECT" || r.Status() != "ok" || r.DownMbps <= 0 {
			t.Fatalf("DIRECT %s (iran starts) not measured: %+v", m, r)
		}
	}
	if r := seen["rev+game-udp"]; r.Mode != "REVERSE" || r.Status() != "ok" || r.DownMbps <= 0 {
		t.Fatalf("rev+game-udp row not measured: %+v", r)
	}
	if r := seen["rev+stealth-tcp"]; r.Mode != "REVERSE" || r.Status() != "ok" || r.DownMbps <= 0 {
		t.Fatalf("rev+stealth-tcp row not measured: %+v", r)
	}
	for _, m := range catalog.Methods {
		if !frpMethod(m) {
			continue
		}
		r, ok := seen["frp+"+m.Name]
		if !ok || r.Status() != "ok" || r.DownMbps <= 0 || r.UpMbps <= 0 {
			t.Fatalf("independent %s row not measured: %+v", m.Name, r)
		}
	}
	if _, ok := seen[CarrierMethod]; ok {
		t.Fatal("legacy aggregate row still present")
	}

}

func atoi(s string) (n int) {
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return
}

func TestFRPRowsDoNotRequireRawSockets(t *testing.T) {
	rows, dir, _ := newRows(probes(), func(int) bool { return false })
	seen := map[string]int{}
	for _, r := range rows {
		seen[r.Method]++
		if strings.HasPrefix(r.Method, "frp+") && (r.Skipped != "" || r.Mode != "REVERSE") {
			t.Fatalf("FRP incorrectly requires raw sockets: %+v", r)
		}
	}
	for _, i := range dir {
		if i != -1 {
			t.Fatal("unusable direct probe mapped to another row")
		}
	}
	for _, m := range catalog.Methods {
		if frpMethod(m) && seen["frp+"+m.Name] != 1 {
			t.Fatalf("missing/duplicate frp+%s", m.Name)
		}
	}
}

func TestFRPFailureRemainsVisibleAndAggregateIsNotRecommended(t *testing.T) {
	rows := []Result{{Method: "frp+gre", Mode: "REVERSE", Sent: 10}, {Method: CarrierMethod, Mode: "REVERSE", Sent: 10, Received: 10, DownMbps: 1000}}
	if !strings.Contains(Verdict("x", rows), "frp+gre") || !strings.Contains(Verdict("x", rows), "BLOCKED") {
		t.Fatal("failed FRP method hidden")
	}
	if BestSettings(rows, 1500).Reverse != "" {
		t.Fatal("aggregate invented a winning method")
	}
}

func TestInvalidLinkAndNetworkResultsRejected(t *testing.T) {
	base := Link{Host: "127.0.0.1", UDPPort: 7712, TCPPort: 7711, TokenHex: NewToken()}
	for _, modify := range []func(*Link){func(l *Link) { l.UDPPort = 0 }, func(l *Link) { l.TCPPort = 65536 }, func(l *Link) { l.TokenHex = "bad" }, func(l *Link) { l.Host = "224.0.0.1" }, func(l *Link) { l.Host = "ff02::1" }} {
		l := base
		modify(&l)
		if _, err := DecodeLink(EncodeLink(l)); err == nil {
			t.Fatalf("accepted invalid link: %+v", l)
		}
	}
	r := Result{Method: "frp+gre", Mode: "REVERSE", Sent: 10, Received: 10}
	if !r.Valid() {
		t.Fatal("valid result rejected")
	}
	for _, bad := range []Result{
		{Method: "gre", Family: "Reverse-L4"},
		{Method: "gre", Phase: "invalid"},
		{Method: "quic-datagram", Mode: "DIRECT", Sent: Probes, Received: Probes, DownMbps: 5, UpMbps: 5},
	} {
		if validResult(bad) {
			t.Errorf("accepted invalid result %+v", bad)
		}
	}
	if validReport(Report{Rows: []Result{{Method: "gre", Phase: "echo"}}}) {
		t.Error("accepted unfinished report")
	}
	r.Skipped = "\x1b[2J"
	if validResult(r) {
		t.Fatal("terminal escape accepted")
	}
	r.Skipped = ""
	r.Received = 11
	if validResult(r) {
		t.Fatal("impossible echo count accepted")
	}
}

func TestClosedUDPPortSkipsUDPAndStillTestsTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	tcpAddr, stopTCP, err := speedtest.StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stopTCP()
	_, tport, _ := net.SplitHostPort(tcpAddr)
	closed, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_, uport, _ := net.SplitHostPort(closed.LocalAddr().String())
	_ = closed.Close()
	l := Link{Host: "127.0.0.1", UDPPort: atoi(uport), TCPPort: atoi(tport), TokenHex: NewToken()}

	rows, err := Run(ctx, l, nil)
	if err != nil {
		t.Fatalf("closed UDP port stopped the test: %v", err)
	}
	var frp int
	for _, r := range rows {
		if strings.HasPrefix(r.Method, "frp+") || r.Method == "stealth-tcp" || r.Method == "rev+stealth-tcp" {
			if r.Status() != "ok" || r.DownMbps <= 0 {
				t.Fatalf("TCP row not measured with UDP closed: %+v", r)
			}
			frp++
			continue
		}
		if r.Mode == "DIRECT" && r.Status() != "skipped" {
			t.Fatalf("DIRECT row should be skipped with UDP closed: %+v", r)
		}
		if r.Status() == "testing" {
			t.Fatalf("row left in testing: %+v", r)
		}
	}
	if frp != 5 { // 3 frp+ core L3 methods + stealth-tcp + rev+stealth-tcp
		t.Fatalf("expected 5 TCP carrier rows, got %d", frp)
	}
}

// RunOnly measures and reports only the methods asked for, in every mode
// they have, and refuses a name that is not a method.
func TestRunOnlyLimitsTheRows(t *testing.T) {
	if err := CheckOnly([]string{"udp", "nope"}); err == nil {
		t.Fatal("unknown method accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	l := Link{Host: "127.0.0.1", TokenHex: NewToken()}
	tcpAddr, stopTCP, err := speedtest.StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stopTCP()
	_, tport, _ := net.SplitHostPort(tcpAddr)
	l.TCPPort = atoi(tport)
	resp, err := Serve(ctx, 0, l.TokenHex)
	if err != nil {
		t.Fatal(err)
	}
	l.L4Port = FreeL4Port()
	resp.SetL4Port(l.L4Port)
	_, port, _ := net.SplitHostPort(resp.UDPAddr)
	l.UDPPort = atoi(port)

	var iranMu sync.Mutex
	var iranSnapshots [][]Result
	resp.SetCallbacks(func(r []Result) {
		iranMu.Lock()
		iranSnapshots = append(iranSnapshots, r)
		iranMu.Unlock()
	}, nil)

	start := time.Now()
	rows, err := RunOnly(ctx, l, nil, []string{"game-udp", "udp"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Result{}
	for _, r := range rows {
		got[r.Method] = r
	}
	if len(got) != 3 {
		t.Fatalf("rows %v, want game-udp, rev+game-udp and udp", got)
	}
	allowed := map[string]bool{"game-udp": true, "rev+game-udp": true, "udp": true}
	for m := range allowed {
		if r, ok := got[m]; !ok || r.Status() != "ok" || r.DownMbps <= 0 || r.Sent != Probes {
			t.Fatalf("%s: %+v", m, r)
		}
	}
	// Verify Iran responder synced Kharej's selection and never tested unselected rows.
	iranMu.Lock()
	snaps := append([][]Result(nil), iranSnapshots...)
	iranMu.Unlock()
	if len(snaps) == 0 {
		t.Fatal("iran responder received no live board updates")
	}
	for _, snap := range snaps {
		if len(snap) != len(allowed) {
			t.Fatalf("iran live board had %d rows, want only %d selected rows: %+v", len(snap), len(allowed), snap)
		}
		for _, r := range snap {
			if !allowed[r.Method] {
				t.Fatalf("iran responder tested unselected method %q", r.Method)
			}
		}
	}
	t.Logf("three rows (%d probes each) in %v", Probes, time.Since(start).Round(time.Second))
}

func TestIncompleteThroughputDoesNotPassOrWin(t *testing.T) {
	for _, rates := range [][2]float64{{0, 0}, {0, 1200}, {1200, 0}} {
		r := Result{Method: "gre", Sent: Probes, Received: Probes, UpMbps: rates[0], DownMbps: rates[1]}
		if r.Status() == "ok" {
			t.Errorf("echo-only or one-way row passed: %+v", r)
		}
		if best := BestSettings([]Result{r}, 0); best.Method != "" {
			t.Errorf("incomplete direct row recommended: %+v", best)
		}
		r.Method, r.Mode = "frp+gre", "REVERSE"
		if best := BestSettings([]Result{r}, 0); best.Reverse != "" {
			t.Errorf("incomplete reverse row recommended: %+v", best)
		}
	}
}

func TestPinnedConnTest(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			r, err := ServeHost(ctx, host, 0, NewToken())
			if err != nil {
				t.Fatal(err)
			}
			r.SetL4Port(FreeL4Port())
			link, err := DecodeLink(EncodeLink(r.TestLink(host, 7711)))
			if err != nil || link.Pin == "" || link.PairKey == "" {
				t.Fatal("missing pin or key", err)
			}
			invalid := link
			invalid.Pin = "bad"
			if _, err := DecodeLink(EncodeLink(invalid)); err == nil {
				t.Fatal("accepted invalid pin")
			}
			methods := []string{catalog.MethodQUICDatagram, catalog.MethodAtlas, catalog.MethodHelios}
			// Exercise the custom picker as one run, using the QUIC alias on IPv4.
			// The listener must measure each selected transport exactly once.
			selected := methods
			if host == "127.0.0.1" {
				methods = append([]string{"ws", "wsmux", "wss", "wssmux"}, methods...)
				selected = []string{"quicgram", "atlas", "helios", "wssmux", "ws", "wsmux", "wss"}
			}
			rows, err := RunOnly(ctx, link, nil, selected)
			if err != nil || len(rows) != len(methods) || !validReport(Report{Rows: rows}) {
				t.Fatalf("rows=%+v err=%v", rows, err)
			}
			for i, row := range rows {
				t.Logf("%s rx=%d down=%.2f up=%.2f", row.Method, row.Received, row.DownMbps, row.UpMbps)
				if row.Method != methods[i] || row.Mode != "REVERSE" || row.Status() != "ok" || row.DownMbps <= 0 || row.UpMbps <= 0 || !row.Valid() {
					t.Errorf("bad result %+v", row)
				}
			}
		})
	}
}

func TestRetiredMethodsAndWrongDirectionsNeverWin(t *testing.T) {
	for _, tc := range [][2]string{
		{"direct+tcp", "DIRECT"}, {"tcp", "DIRECT"}, {"ws", "DIRECT"}, {"wsmux", "DIRECT"}, {"rev+wg-stealth", "REVERSE"}, {"game-dtls", "DIRECT"}, {"frp+6to4", "REVERSE"}, {"rev+direct+tcp", "REVERSE"}, {"rev+game-udp", "DIRECT"}, {"gre", "REVERSE"},
	} {
		r := Result{Method: tc[0], Mode: tc[1], Sent: Probes, Received: Probes, DownMbps: 100, UpMbps: 200}
		if r.Valid() || validReport(Report{Rows: []Result{r}}) {
			t.Errorf("unsafe report accepted: %+v", r)
		}
		if m, _ := Recommend([]Result{r}); m != "" {
			t.Errorf("recommended %s", m)
		}
		if best := BestSettings([]Result{r}, 1500); best.Method != "" || best.Reverse != "" {
			t.Errorf("recommended %+v", best)
		}
	}
	for _, name := range []string{"pck", "udpmux", "direct+tcp", "29"} {
		if validL4(name) {
			t.Errorf("accepted layer 4 request for %s", name)
		}
	}
	if !validL4("game-kcp") {
		t.Errorf("expected validL4(game-kcp) == true")
	}
	revGameKCP := Result{Method: "game-kcp", Family: string(catalog.FamilyGaming), Mode: "REVERSE", Sent: Probes, Received: Probes, DownMbps: 100, UpMbps: 120}
	if !revGameKCP.Valid() {
		t.Errorf("expected valid REVERSE game-kcp result, got invalid: %+v", revGameKCP)
	}
	dirGameKCP := Result{Method: "game-kcp", Family: string(catalog.FamilyGaming), Mode: "DIRECT", Sent: Probes, Received: Probes, DownMbps: 100, UpMbps: 120}
	if dirGameKCP.Valid() {
		t.Errorf("expected DIRECT game-kcp result to be rejected: %+v", dirGameKCP)
	}
}

func TestStealthWSIndependentDirections(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	l := Link{Host: "127.0.0.1", TokenHex: NewToken(), L4Port: FreeL4Port(), TCPPort: 7711}
	r, err := Serve(ctx, 0, l.TokenHex)
	if err != nil {
		t.Fatal(err)
	}
	r.SetL4Port(l.L4Port)
	l.UDPPort = r.udp.LocalAddr().(*net.UDPAddr).Port
	live := map[string]bool{}
	ctx = WithLive(ctx, func(v LiveTelemetry) {
		if v.RxMbps > 0 || v.TxMbps > 0 {
			live[v.Method] = true
		}
	})
	rows, err := RunOnly(ctx, l, nil, []string{"stealth-ws"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected only stealth-ws, got %+v", rows)
	}
	for i, method := range []string{"stealth-ws", "rev+stealth-ws"} {
		row := rows[i]
		if row.Method != method || row.Mode != []string{"DIRECT", "REVERSE"}[i] || row.Status() != "ok" || !live[method] || row.DownPeakMbps <= 0 || row.UpPeakMbps <= 0 {
			t.Errorf("missing independent measurement for %s: %+v, live=%v", method, row, live)
		}
	}
}

func TestProbeWireIDsSurviveCatalogChanges(t *testing.T) {
	// v2.2.1 assigned the trailer and CTCTL1 IDs by probe order.
	old := []string{"6to4", "ipip", "gre", "xgre", "xgre-ip", "eoip", "vxlan", "wg-stealth", "rudp-fec", "game-udp", "game-fec", "game-dup", "game-dtls"}
	ps := probes()
	for id, name := range append(old, "wireguard") {
		idx := probeIndex(ps, byte(id))
		m, ok := catalog.LookupMethod(name)
		if !ok || m.Legacy {
			if idx != -1 {
				t.Errorf("retired ID %d reused by %s", id, ps[idx].method)
			}
			continue
		}
		if idx < 0 || ps[idx].method != name {
			t.Fatalf("ID %d no longer maps to %s", id, name)
		}
		pkt := buildProbe(ps[idx], kindPing, 0, nil, nil)
		if got := pkt[len(pkt)-trailerLen+1]; got != byte(id) {
			t.Errorf("%s emitted ID %d, want %d", name, got, id)
		}
	}
}

func TestResponderRejectsUnavailableSelections(t *testing.T) {
	r := &Responder{ps: probes()}
	for _, selection := range []string{"direct+tcp", "pck,udpmux", "game-dtls", "frp+rev+gre"} {
		r.only = parseOnlyPayload([]byte(selection))
		r.resetRowsLocked()
		if len(r.rows) != 0 {
			t.Errorf("%s unexpectedly started %d rows", selection, len(r.rows))
		}
	}
	for _, method := range []string{"ws", "wsmux", "wss", "wssmux"} {
		r.only = parseOnlyPayload([]byte(method + ",udpmux"))
		r.resetRowsLocked()
		if !validL4(method) || len(r.rows) != 1 || r.rows[0].Method != method || r.rows[0].Mode != "REVERSE" {
			t.Fatalf("expected only Reverse %s, got %+v", method, r.rows)
		}
	}
	r.only = parseOnlyPayload([]byte("stealth-ws"))
	r.resetRowsLocked()
	if len(r.rows) != 2 || r.rows[0].Method != "stealth-ws" || r.rows[1].Method != "rev+stealth-ws" {
		t.Fatalf("unexpected rows: %+v", r.rows)
	}
	if err := r.startStealthWS("127.0.0.1", []byte("1234|tcp"), 4321); err == nil {
		t.Fatal("accepted a direct L4 payload")
	}
}

func TestLayer4WhenControlUDPBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	r, err := ServeHost(ctx, "127.0.0.1", 0, NewToken())
	if err != nil {
		t.Fatal(err)
	}
	r.SetL4Port(FreeL4Port())
	addr, stop, err := r.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	_, port, _ := net.SplitHostPort(addr)
	link := r.TestLink("127.0.0.1", atoi(port))
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	link.UDPPort = sink.LocalAddr().(*net.UDPAddr).Port
	if c := dialTestControl(ctx, link, make([]byte, tokenLen)); c != nil {
		c.Close()
		t.Fatal("wrong control token accepted")
	}
	rows, err := RunOnly(ctx, link, nil, []string{"ws", "helios"})
	if err != nil || len(rows) != 2 || !rows[0].Valid() || !rows[1].Valid() {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	reported := make(chan Report, 1)
	r.SetCallbacks(nil, func(rep Report) { reported <- rep })
	SendReport(ctx, link, rows, BestSettings(rows, 1500))
	select {
	case rep := <-reported:
		if len(rep.Rows) != len(rows) || rep.Peer != "127.0.0.1" {
			t.Fatal("incomplete report")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("report missing after lost UDP control")
	}

}
