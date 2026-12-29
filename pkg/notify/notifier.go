package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	mrand "math/rand/v2"
	"os"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tgrelay"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/version"
)

const (
	tick           = 5 * time.Second
	downAfter      = 45 * time.Second
	pollWait       = 25 * time.Second
	maxPollBackoff = 30 * time.Second
)

// Notifier is the alerting and bot-admin side of the agent. Its hooks are replaced in tests.
type Notifier struct {
	StoreDir string
	Now      func() time.Time
	Alive    func(tc catalog.TunnelConfig) bool
	// LocalUp distinguishes a running local tunnel from a verified peer.
	LocalUp func(tc catalog.TunnelConfig) bool
	// Probe sends a real active test payload through tc before declaring an
	// idle tunnel disconnected. When nil, Alive is called a second time.
	Probe func(tc catalog.TunnelConfig) bool
	// Ping measures live RTT, jitter, and packet loss for /start network health.
	// When nil, defaults to Alive/Probe status only.
	Ping          func(tc catalog.TunnelConfig) tunnel.PingResult
	Enabled       func(tc catalog.TunnelConfig) bool
	OnBackup      func(name string) bool
	Traffic       func(name string) (rx, tx uint64)
	RestartTunnel func(tc catalog.TunnelConfig) error
	StartTunnel   func(tc catalog.TunnelConfig) error
	StopTunnel    func(tc catalog.TunnelConfig) error
	Logs          func(tc catalog.TunnelConfig, n int) string
	Since         func(tc catalog.TunnelConfig) string
	Host          string
	BootID        func() string

	mu           sync.Mutex
	stateMu      sync.Mutex
	cfg          Config
	cfgTime      time.Time
	bot          *Bot
	cmdKey       string
	pollCancel   context.CancelFunc
	pollWake     chan struct{}
	startBusy    bool
	status       Status
	watch        map[string]*tunnelWatch
	restoreWait  map[int64]restorePrompt
	quotaWait    map[int64]quotaPrompt
	adminWait    map[int64]adminPrompt
	packWait     map[int64]packPrompt
	ownerPremium *bool
	emoji        emojiCache
	started      bool
	lastDaily    string
	out          chan outMsg
}

type quotaPrompt struct {
	tunnel  string
	expires time.Time
}

type adminPrompt struct {
	expires time.Time
}

type packPrompt struct {
	expires time.Time
}

type tunnelWatch struct {
	lastOK    time.Time
	downSince time.Time
	reported  bool
}

type outMsg struct {
	richHTML string
	text     string
	rows     [][]Button
}

type state struct {
	Version        string               `json:"version"`
	BootID         string               `json:"boot_id"`
	LastDaily      string               `json:"last_daily"`
	LastAutoBackup time.Time            `json:"last_auto_backup,omitempty"`
	OwnerPremium   *bool                `json:"owner_premium,omitempty"`
	Traffic        map[string][2]uint64 `json:"traffic"`
}

func New(storeDir string, alive func(catalog.TunnelConfig) bool, enabled func(catalog.TunnelConfig) bool) *Notifier {
	host, _ := os.Hostname()
	return &Notifier{
		StoreDir:      storeDir,
		Now:           time.Now,
		Alive:         alive,
		Probe:         tunnel.ProbeAlive,
		Ping:          tunnel.MeasurePing,
		Enabled:       enabled,
		OnBackup:      tunnel.OnBackup,
		Traffic:       tunnel.TrafficTotal,
		RestartTunnel: tunnel.Apply,
		StartTunnel:   tunnel.Apply,
		StopTunnel:    tunnel.Stop,
		Logs:          tunnel.Logs,
		Since:         tunnel.Since,
		Host:          host,
		BootID: func() string {
			b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
			return strings.TrimSpace(string(b))
		},
		watch:       map[string]*tunnelWatch{},
		restoreWait: map[int64]restorePrompt{},
		quotaWait:   map[int64]quotaPrompt{},
		adminWait:   map[int64]adminPrompt{},
		packWait:    map[int64]packPrompt{},
		out:         make(chan outMsg, 64),
		pollWake:    make(chan struct{}, 1),
	}
}

// Run watches the tunnels and talks to Telegram until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	n.reload()
	go n.sender(ctx)
	go n.poller(ctx)
	go n.runSponsor(ctx)
	go n.runAutoBackup(ctx)
	t := time.NewTicker(tick)
	defer t.Stop()
	defer func() {
		n.mu.Lock()
		if n.bot != nil {
			n.bot.hc.CloseIdleConnections()
		}
		n.mu.Unlock()
	}()
	for {
		n.Step()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (n *Notifier) prunePrompts(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, p := range n.restoreWait {
		if !now.Before(p.expires) {
			delete(n.restoreWait, k)
		}
	}
	for k, p := range n.quotaWait {
		if !now.Before(p.expires) {
			delete(n.quotaWait, k)
		}
	}
	for k, p := range n.adminWait {
		if !now.Before(p.expires) {
			delete(n.adminWait, k)
		}
	}
	for k, p := range n.packWait {
		if !now.Before(p.expires) {
			delete(n.packWait, k)
		}
	}
}

// Step reloads the settings and does one round of checks.
func (n *Notifier) Step() {
	n.prunePrompts(n.Now())
	n.reload()
	n.mu.Lock()
	cfg := n.cfg
	n.mu.Unlock()
	if !cfg.Configured() {
		n.setState("off")
		return
	}
	n.setState("on")
	if !n.started {
		n.started = true
		n.announceStart(cfg)
	}
	if !cfg.Down && !cfg.Daily {
		return
	}
	_, st, _ := n.current()
	if cfg.Down {
		n.checkTunnels(st)
	}
	if cfg.Daily {
		n.checkDaily(cfg, st)
	}
}

func (n *Notifier) reload() {
	fi, err := os.Stat(ConfigPath)
	n.mu.Lock()
	if err == nil && fi.ModTime().Equal(n.cfgTime) && n.bot != nil {
		n.mu.Unlock()
		return
	}
	cfg, err := LoadConfig()
	if err != nil {
		log.Printf("telegram: %v", err)
	}
	if err == nil && fi != nil {
		n.cfgTime = fi.ModTime()
	} else {
		n.cfgTime = time.Time{}
	}
	if cfg.Token != n.cfg.Token || cfg.Configured() != n.cfg.Configured() {
		if n.pollCancel != nil {
			n.pollCancel()
		}
		select {
		case n.pollWake <- struct{}{}:
		default:
		}
	}
	if cfg.Token != n.cfg.Token || n.bot == nil {
		dir := n.StoreDir
		if n.bot != nil {
			n.bot.hc.CloseIdleConnections()
		}
		n.cmdKey = ""
		n.bot = NewBot(cfg.Token).Via(func() []tgrelay.Route { return RelayRoutes(dir) })
	}
	n.cfg = cfg
	needOwnerPrem := n.ownerPremium == nil
	n.mu.Unlock()
	if needOwnerPrem {
		n.stateMu.Lock()
		s := n.loadState()
		n.stateMu.Unlock()
		if s.OwnerPremium != nil {
			v := *s.OwnerPremium
			n.mu.Lock()
			if n.ownerPremium == nil {
				n.ownerPremium = &v
			}
			n.mu.Unlock()
		}
	}
}

func (n *Notifier) current() (Config, *catalog.Store, bool) {
	n.mu.Lock()
	cfg := n.cfg
	n.mu.Unlock()
	st, err := catalog.LoadStore(n.StoreDir)
	if err != nil {
		return cfg, &catalog.Store{}, false
	}
	return cfg, st, IranServer(st)
}

// IranServer reports whether this server has any Iran-role tunnel.
func IranServer(st *catalog.Store) bool {
	for _, tc := range st.Tunnels {
		if tc.Role == "iran" {
			return true
		}
	}
	return false
}

func (n *Notifier) setState(s string) {
	n.mu.Lock()
	changed := n.status.State != s
	n.status.State = s
	n.mu.Unlock()
	if changed {
		n.writeStatus()
	}
}

func (n *Notifier) writeStatus() {
	n.mu.Lock()
	n.status.Updated = n.Now()
	s := n.status
	n.mu.Unlock()
	_ = writeJSON(StatusPath, s, 0o644)
}

func (n *Notifier) send(text string, rows [][]Button) {
	n.sendView(View{Text: text, Rows: rows})
}

func (n *Notifier) sendView(v View) {
	select {
	case n.out <- outMsg{richHTML: v.RichHTML, text: v.Text, rows: v.Rows}:
	default:
		log.Printf("telegram: queue full, dropped: %s", firstLine(v.Text))
	}
}

func (n *Notifier) sender(ctx context.Context) {
	for {
		var m outMsg
		select {
		case <-ctx.Done():
			return
		case m = <-n.out:
		}
		n.mu.Lock()
		bot, targets := n.bot, n.cfg.AlertTargets()
		n.mu.Unlock()
		if bot == nil || len(targets) == 0 {
			continue
		}
		if n.premiumEmojiEligible(bot) {
			n.ensureEmojiPack(ctx, bot)
		}
		v := n.upgradeView(View{RichHTML: m.richHTML, Text: m.text, Rows: m.rows})
		var lastErr error
		sentAny := false
		for _, chat := range targets {
			var err error
			for try := 0; try < 4; try++ {
				sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				_, err = bot.SendView(sctx, chat, v)
				cancel()
				if err == nil {
					sentAny = true
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(try+1) * 5 * time.Second):
				}
			}
			if err != nil {
				lastErr = err
			}
		}
		n.mu.Lock()
		if lastErr != nil && !sentAny {
			n.status.LastError = lastErr.Error()
			log.Printf("telegram: %v", lastErr)
		} else {
			n.status.LastSent, n.status.LastError = n.Now(), ""
		}
		n.mu.Unlock()
		n.writeStatus()
	}
}

// QuotaAlert notifies all configured admins when a tunnel reaches its traffic
// quota and is automatically stopped, attaching color-coded one-tap recovery buttons.
func (n *Notifier) QuotaAlert(tc catalog.TunnelConfig, usedBytes, limitBytes uint64) {
	n.mu.Lock()
	cfg := n.cfg
	n.mu.Unlock()
	if !cfg.Configured() {
		return
	}
	lang := n.lang()
	text := tr(lang, "quota.hit", esc(tc.Name), esc(n.Host), bytesStr(usedBytes), bytesStr(limitBytes))
	rows := [][]Button{
		{
			n.btn("override", tr(lang, "l.overrideStart"), "success", "go:"+tc.Name),
			n.btn("reset", tr(lang, "l.resetQuota"), "danger", "qr:"+tc.Name),
		},
		{
			n.btn("quota", tr(lang, "l.addQuota"), "primary", "qa-ask:"+tc.Name),
			n.btn("search", tr(lang, "l.openTunnel"), "", "tn:"+tc.Name),
		},
	}
	n.send(text, rows)
}

func (n *Notifier) announceStart(cfg Config) {
	n.stateMu.Lock()
	defer n.stateMu.Unlock()
	prev := n.loadState()
	cur := n.BootID()
	lang := n.lang()
	why := tr(lang, "why.svc")
	switch {
	case prev.Version != "" && prev.Version != version.Version:
		why = tr(lang, "why.upd", esc(prev.Version), esc(version.Version))
	case prev.BootID != "" && prev.BootID != cur:
		why = tr(lang, "why.boot")
	case prev.Version == "":
		why = tr(lang, "why.on")
	}
	prev.Version, prev.BootID = version.Version, cur
	n.saveState(prev)
	if cfg.Restart {
		n.send(tr(lang, "up", esc(n.Host), why, esc(version.Version)), nil)
	}
}

func (n *Notifier) checkTunnels(st *catalog.Store) {
	now := n.Now()
	lang := n.lang()
	seen := map[string]bool{}
	for _, tc := range st.Tunnels {
		seen[tc.Name] = true
		w := n.watch[tc.Name]
		if w == nil {
			w = &tunnelWatch{lastOK: now}
			n.watch[tc.Name] = w
		}
		if !n.Enabled(tc) {
			w.lastOK, w.reported = now, false
			continue
		}
		if n.Alive(tc) {
			if w.reported {
				n.send(tr(lang, "back", esc(tc.Name), humanIn(lang, now.Sub(w.downSince)), esc(n.method(tc))), nil)
			}
			w.lastOK, w.reported = now, false
			continue
		}
		if !w.reported && now.Sub(w.lastOK) >= downAfter {
			// Active Data Probe: before claiming the tunnel is down, send a real test
			// payload through the tunnel to make sure it is not just idle.
			if (n.Probe != nil && n.Probe(tc)) || n.Alive(tc) {
				w.lastOK, w.reported = now, false
				continue
			}
			w.reported, w.downSince = true, w.lastOK
			msg := tr(lang, "down", esc(tc.Name), humanIn(lang, now.Sub(w.lastOK)), esc(n.method(tc)), esc(n.Host))
			if tc.BackupMethod != "" {
				msg += tr(lang, "down.fo", esc(tc.BackupMethod))
			}
			n.send(msg, nil)
		}
	}
	for name := range n.watch {
		if !seen[name] {
			delete(n.watch, name)
		}
	}
}

// Failover is called by the agent when it switches a tunnel.
func (n *Notifier) Failover(tc catalog.TunnelConfig, backup bool, why string) {
	n.mu.Lock()
	cfg := n.cfg
	n.mu.Unlock()
	if !cfg.Configured() || !cfg.Failover {
		return
	}
	lang := n.lang()
	to, icon := tc.Method, n.em("return")
	if backup {
		to, icon = tc.BackupMethod, n.em("switch")
	}
	n.send(tr(lang, "switched", icon, esc(tc.Name), esc(activeMethodLabel(tc.Name, to)), esc(whyIn(lang, why))), nil)
}

func (n *Notifier) checkDaily(cfg Config, st *catalog.Store) {
	now := n.Now()
	at, _ := time.Parse("15:04", cfg.DailyAt)
	due := time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), 0, 0, now.Location())
	today := now.Format("2006-01-02")
	if now.Before(due) || n.lastDaily == today {
		return
	}
	s := n.loadState()
	if s.LastDaily == today {
		n.lastDaily = today
		return
	}
	n.lastDaily = today
	n.stateMu.Lock()
	s = n.loadState()
	v := n.report(st, &s)
	s.LastDaily = today
	n.saveState(s)
	n.stateMu.Unlock()
	n.sendView(v)
}

func (n *Notifier) report(st *catalog.Store, s *state) View {
	lang := n.lang()
	n.mu.Lock()
	admins := n.cfg.AdminIDs()
	n.mu.Unlock()
	nowStr := n.Now().Format("2006-01-02 15:04")
	tcs := sorted(st.Tunnels)

	// Collect rows once for both Rich HTML native table and <pre> fallback.
	type row struct {
		name  string
		rx    uint64
		tx    uint64
		cap   string
		hasD  bool
		dRx   uint64
		dTx   uint64
		isArc bool
	}
	next := map[string][2]uint64{}
	var rows []row
	var allRx, allTx uint64
	for _, tc := range tcs {
		rx, tx := n.Traffic(tc.Name)
		next[tc.Name] = [2]uint64{rx, tx}
		allRx += rx
		allTx += tx
		capStr := "∞"
		if tc.QuotaGB > 0 {
			pct := 0
			if lim := tunnel.QuotaLimitBytes(tc.QuotaGB); lim > 0 {
				pct = int(min((rx+tx)*100/lim, 100))
			}
			capStr = fmt.Sprintf("%d%%/%.0fG", pct, tc.QuotaGB)
			if tc.QuotaStopped {
				capStr += "!"
			} else if tc.QuotaOverride {
				capStr += "*"
			}
		}
		r := row{name: tc.Name, rx: rx, tx: tx, cap: capStr}
		if old, ok := s.Traffic[tc.Name]; ok && rx >= old[0] && tx >= old[1] {
			r.hasD, r.dRx, r.dTx = true, rx-old[0], tx-old[1]
		}
		rows = append(rows, r)
	}
	if st.ArchivedRx > 0 || st.ArchivedTx > 0 {
		allRx += st.ArchivedRx
		allTx += st.ArchivedTx
		rows = append(rows, row{name: "archived", rx: st.ArchivedRx, tx: st.ArchivedTx, cap: "—", isArc: true})
	}
	s.Traffic = next

	adminStrs := make([]string, len(admins))
	for i, id := range admins {
		adminStrs[i] = fmt.Sprintf("%d", id)
	}
	adminsJoined := "—"
	if len(adminStrs) > 0 {
		adminsJoined = strings.Join(adminStrs, ", ")
	}

	// 1. Standard HTML fallback (<pre> box table + Server Total + Admins).
	var fb strings.Builder
	fb.WriteString(n.em("report") + " " + tr(lang, "report.headTitle", esc(n.Host)) + "\n")
	fb.WriteString(n.em("calendar") + " " + nowStr + "\n")
	fb.WriteString(tr(lang, "rule") + "\n")
	if len(rows) == 0 {
		fb.WriteString(tr(lang, "noTunnels") + "\n")
	} else {
		fb.WriteString("<pre>")
		fb.WriteString(pad("TUNNEL", 10) + pad("DOWN", 8) + pad("UP", 8) + "QUOTA\n")
		fb.WriteString(strings.Repeat("─", 34) + "\n")
		for _, r := range rows {
			fb.WriteString(esc(pad(r.name, 10)) + esc(pad(shortBytes(r.rx), 8)) + esc(pad(shortBytes(r.tx), 8)) + esc(r.cap) + "\n")
			if r.hasD {
				fmt.Fprintf(&fb, "  Δ ↓%-8s ↑%s\n", shortBytes(r.dRx), shortBytes(r.dTx))
			}
		}
		fb.WriteString(strings.Repeat("─", 34) + "\n")
		fmt.Fprintf(&fb, "%s%s%s%s", pad("TOTAL Σ", 10), pad(shortBytes(allRx), 8), pad(shortBytes(allTx), 8), shortBytes(allRx+allTx))
		fb.WriteString("</pre>\n")
	}
	fmt.Fprintf(&fb, "%s <b>%s</b> <code>%s</code> (↓%s · ↑%s)\n",
		n.em("server"), tr(lang, "report.serverVol"), bytesStr(allRx+allTx), shortBytes(allRx), shortBytes(allTx))
	fmt.Fprintf(&fb, "%s <b>%s</b> (%d): <code>%s</code>\n",
		n.em("admins"), tr(lang, "report.adminsLbl"), len(admins), esc(adminsJoined))
	fb.WriteString(tr(lang, "report.lgd"))

	// 2. Native Bot API 10.1+ Rich HTML Table.
	var rh strings.Builder
	fmt.Fprintf(&rh, "<p>%s <b>%s</b> · <code>%s</code></p>", n.em("report"), tr(lang, "report.headTitle", esc(n.Host)), nowStr)
	if len(rows) > 0 {
		hTun, hDn, hUp, hQ := "تانل", "دریافت ↓", "ارسال ↑", "سهمیه"
		hTot := "مجموع سرور (Σ)"
		if lang == "en" {
			hTun, hDn, hUp, hQ = "Tunnel", "Down ↓", "Up ↑", "Quota"
			hTot = "Server Total Σ"
		}
		rh.WriteString(`<table border="1"><thead><tr>`)
		fmt.Fprintf(&rh, "<th>%s</th><th>%s</th><th>%s</th><th>%s</th>", hTun, hDn, hUp, hQ)
		rh.WriteString("</tr></thead><tbody>")
		for _, r := range rows {
			nameCell := "<code>" + esc(r.name) + "</code>"
			if r.isArc {
				nameCell = "<i>" + esc(r.name) + "</i>"
			}
			dnCell := esc(shortBytes(r.rx))
			upCell := esc(shortBytes(r.tx))
			if r.hasD {
				dnCell += " (+" + esc(shortBytes(r.dRx)) + ")"
				upCell += " (+" + esc(shortBytes(r.dTx)) + ")"
			}
			fmt.Fprintf(&rh, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>", nameCell, ltr(dnCell), ltr(upCell), ltr(esc(r.cap)))
		}
		fmt.Fprintf(&rh, "<tr><td><b>%s</b></td><td><b>%s</b></td><td><b>%s</b></td><td><b>%s</b></td></tr>",
			hTot, ltr(esc(shortBytes(allRx))), ltr(esc(shortBytes(allTx))), ltr(esc(bytesStr(allRx+allTx))))
		rh.WriteString("</tbody></table>")
	} else {
		fmt.Fprintf(&rh, "<p>%s</p>", tr(lang, "noTunnels"))
	}
	// Server volume & Admins compact summary table right inside Traffic Report.
	hItem, hVal := "بخش", "اطلاعات"
	if lang == "en" {
		hItem, hVal = "Summary", "Details"
	}
	rh.WriteString(`<table border="1"><thead><tr>`)
	fmt.Fprintf(&rh, "<th>%s</th><th>%s</th>", hItem, hVal)
	rh.WriteString("</tr></thead><tbody>")
	fmt.Fprintf(&rh, "<tr><td>%s <b>%s</b></td><td><code>%s</code> %s</td></tr>",
		n.em("server"), tr(lang, "report.serverVol"), esc(bytesStr(allRx+allTx)), ltr(fmt.Sprintf("(↓%s · ↑%s)", esc(shortBytes(allRx)), esc(shortBytes(allTx)))))
	fmt.Fprintf(&rh, "<tr><td>%s <b>%s (%d)</b></td><td><code>%s</code></td></tr>",
		n.em("admins"), tr(lang, "report.adminsLbl"), len(admins), esc(adminsJoined))
	rh.WriteString("</tbody></table>")
	fmt.Fprintf(&rh, "<p><i>%s</i></p>", tr(lang, "report.lgd"))

	return View{RichHTML: rh.String(), Text: fb.String()}
}

func shortBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%c", float64(n)/float64(div), "KMGTPE"[exp])
}

func (n *Notifier) method(tc catalog.TunnelConfig) string {
	method := tc.Method
	if tc.BackupMethod != "" && n.OnBackup(tc.Name) {
		method = tr(n.lang(), "backupOf", activeMethodLabel(tc.Name, tc.BackupMethod), tc.Method)
	} else {
		method = activeMethodLabel(tc.Name, method)
	}
	if tc.LegacyDirectL4() {
		method += " (Legacy Direct L4)"
	}
	return method
}

func activeMethodLabel(name, method string) string {
	if method != catalog.MethodAtlas {
		return method
	}
	path, switches := tunnel.AtlasTransportStatus(name)
	if path == "" {
		return method
	}
	return fmt.Sprintf("%s · %s (%d switches)", method, strings.ToUpper(path), switches)
}

func (n *Notifier) peerState(tc catalog.TunnelConfig) string {
	switch {
	case n.Alive(tc):
		return "up"
	case n.LocalUp != nil && n.LocalUp(tc):
		return "awaiting"
	case !n.Enabled(tc):
		return "paused"
	default:
		return "down"
	}
}

func (n *Notifier) state(lang string, tc catalog.TunnelConfig) (icon, word string) {
	switch n.peerState(tc) {
	case "up":
		return "🟢", tr(lang, "st.up")
	case "awaiting":
		return "🟡", tr(lang, "st.awaiting")
	case "paused":
		return "⏸", tr(lang, "st.stopped")
	default:
		return "🔴", tr(lang, "st.down")
	}
}

func (n *Notifier) loadState() state {
	var s state
	if b, err := os.ReadFile(StatePath); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func (n *Notifier) saveState(s state) { _ = writeJSON(StatePath, s, 0o600) }

func jitterBackoff(base time.Duration) time.Duration {
	if jitter := base / 4; jitter > 0 {
		return base + time.Duration(mrand.Int64N(int64(jitter)))
	}
	return base
}

func retryDelay(err error, delay time.Duration) time.Duration {
	var api *APIError
	if errors.As(err, &api) && api.RetryAfter > 0 {
		return max(delay, time.Duration(min(api.RetryAfter, 86400))*time.Second)
	}
	return min(maxPollBackoff, jitterBackoff(delay))
}

// Only one request may own the update cursor. A replacement bot must never
// inherit the previous bot's offset or its retry delay.
func (n *Notifier) poller(ctx context.Context) {
	var owner *Bot
	var offset int64
	var advanced time.Time
	backoff := time.Second
	emptyBackoff := time.Second
	for ctx.Err() == nil {
		n.mu.Lock()
		bot, enabled := n.bot, n.cfg.Configured()
		select {
		case <-n.pollWake:
		default:
		}
		if bot == nil || !enabled {
			n.mu.Unlock()
			t := time.NewTimer(tick)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-n.pollWake:
				t.Stop()
			case <-t.C:
			}
			continue
		}
		pollCtx, cancel := context.WithCancel(ctx)
		n.pollCancel = cancel
		n.mu.Unlock()
		if owner != bot {
			owner, offset, backoff, emptyBackoff = bot, 0, time.Second, time.Second
		}
		// Telegram can choose a new sequence after a long inactive period.
		if offset != 0 && n.Now().Sub(advanced) >= 6*24*time.Hour {
			offset = 0
		}
		callStart := time.Now()
		ups, err := bot.Updates(pollCtx, offset, pollWait)
		callElapsed := time.Since(callStart)
		cancelled := pollCtx.Err() != nil
		cancel()
		n.mu.Lock()
		n.pollCancel = nil
		stale := bot != n.bot || !n.cfg.Configured()
		n.mu.Unlock()
		if cancelled || stale {
			continue
		}
		if err != nil {
			bot.hc.CloseIdleConnections()
			message := err.Error()
			if Conflict(err) {
				message = "another getUpdates request or webhook is active; retrying automatically"
			}
			n.setButtons(message)
			delay := retryDelay(err, backoff)
			backoff = min(maxPollBackoff, backoff*2)
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-n.pollWake:
				t.Stop()
			case <-t.C:
			}
			continue
		}
		backoff = time.Second
		n.setButtons("ok")
		if len(ups) == 0 && callElapsed < time.Second {
			// Guard against proxies or endpoints that answer getUpdates immediately
			// with an empty 200 OK instead of honoring long-polling.
			delay := min(maxPollBackoff, jitterBackoff(emptyBackoff))
			emptyBackoff = min(maxPollBackoff, emptyBackoff*2)
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-n.pollWake:
				t.Stop()
			case <-t.C:
			}
			continue
		}
		emptyBackoff = time.Second
		for _, u := range ups {
			if ctx.Err() != nil {
				return
			}
			n.mu.Lock()
			active := bot == n.bot && n.cfg.Configured()
			n.mu.Unlock()
			if !active {
				break
			}
			if u.UpdateID < offset {
				continue
			}
			n.Handle(ctx, bot, u)
			offset = u.UpdateID + 1
			advanced = n.Now()
		}
		// Command registration is optional and must not delay the first reply.
		cmdCtx, stop := context.WithTimeout(ctx, 4*time.Second)
		n.setCommands(cmdCtx, bot)
		stop()
	}
}

func (n *Notifier) setButtons(s string) {
	n.mu.Lock()
	changed := n.status.Buttons != s
	n.status.Buttons = s
	n.mu.Unlock()
	if changed {
		n.writeStatus()
	}
}

func esc(s string) string { return html.EscapeString(s) }

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func bytesStr(n uint64) string {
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
