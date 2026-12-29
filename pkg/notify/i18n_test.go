package notify

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

var (
	fmtVerbRE     = regexp.MustCompile(`%(?:\[\d+\])?[-+# 0]*\d*(\.\d+)?([svdfTtbcqxXoUeEgGp%])`)
	persianRuneRE = regexp.MustCompile(`[\x{0600}-\x{06FF}]`)
)

// extractFormatSig returns an ordered signature for every fmt.Sprintf verb
// (precision + conversion verb letter), ignoring width/zero-padding flags on
// integers so natural "%02d" in English matches "%d" in Persian.
func extractFormatSig(s string) []string {
	matches := fmtVerbRE.FindAllStringSubmatch(s, -1)
	var out []string
	for _, m := range matches {
		if m[2] == "%" {
			continue
		}
		out = append(out, m[1]+m[2])
	}
	return out
}

func TestI18nParityAndNoStrayPersian(t *testing.T) {
	if len(messages) == 0 {
		t.Fatal("messages map is empty")
	}
	for key, pair := range messages {
		fa, en := pair[0], pair[1]
		if strings.TrimSpace(fa) == "" {
			t.Errorf("key %q has empty Persian (fa) translation", key)
		}
		if strings.TrimSpace(en) == "" {
			t.Errorf("key %q has empty English (en) translation", key)
		}
		faVerbs := extractFormatSig(fa)
		enVerbs := extractFormatSig(en)
		if len(faVerbs) != len(enVerbs) {
			t.Errorf("key %q format verb count mismatch: fa=%v en=%v", key, faVerbs, enVerbs)
			continue
		}
		for i := range faVerbs {
			if faVerbs[i] != enVerbs[i] {
				t.Errorf("key %q format verb[%d] mismatch: fa=%v en=%v", key, i, faVerbs, enVerbs)
			}
		}
	}

	faCmds, enCmds := botCommands["fa"], botCommands["en"]
	if len(faCmds) == 0 || len(faCmds) != len(enCmds) {
		t.Fatalf("botCommands mismatch: fa=%d en=%d", len(faCmds), len(enCmds))
	}
	for i := range faCmds {
		if faCmds[i].Command != enCmds[i].Command {
			t.Errorf("botCommands[%d] mismatch: fa=%q en=%q", i, faCmds[i].Command, enCmds[i].Command)
		}
		if strings.TrimSpace(faCmds[i].Description) == "" || strings.TrimSpace(enCmds[i].Description) == "" {
			t.Errorf("botCommands[%d] (%q) has empty description", i, faCmds[i].Command)
		}
	}

	// Ensure no stray hardcoded Persian string literals remain outside i18n.go.
	// Rune literals in normalizeDigits ('۰'..'۹', '٫', '،') are not String tokens.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "i18n.go" {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			lit, ok := node.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if persianRuneRE.MatchString(val) {
				pos := fset.Position(lit.Pos())
				t.Errorf("stray hardcoded Persian string outside i18n.go at %s:%d: %q", path, pos.Line, val)
			}
			return true
		})
	}
}

func TestConfigLangDefaultsAndBackwardCompat(t *testing.T) {
	prevCfg := ConfigPath
	t.Cleanup(func() { ConfigPath = prevCfg })
	dir := t.TempDir()
	ConfigPath = filepath.Join(dir, "telegram.json")

	def := DefaultConfig()
	if def.Lang != "auto" || def.DetectedLang != "" {
		t.Fatalf("DefaultConfig() = (lang=%q, detected=%q), want (auto, \"\")", def.Lang, def.DetectedLang)
	}

	// Legacy config missing lang defaults to auto.
	if err := os.WriteFile(ConfigPath, []byte(`{"token":"`+testToken+`","chat_id":"1001"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig()
	if err != nil || c.Lang != "auto" {
		t.Fatalf("legacy missing lang load = (%+v, %v), want lang=auto", c, err)
	}

	// Existing saved configs with explicit "fa" or "en" stay untouched.
	for _, want := range []string{"fa", "en"} {
		if err := os.WriteFile(ConfigPath, []byte(`{"token":"`+testToken+`","chat_id":"1001","lang":"`+want+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadConfig()
		if err != nil || got.Lang != want {
			t.Fatalf("saved lang=%q loaded as (%q, %v)", want, got.Lang, err)
		}
	}

	// Validation rejects unknown Lang or DetectedLang.
	badLang := DefaultConfig()
	badLang.Token, badLang.ChatID, badLang.Lang = testToken, "1001", "fr"
	if err := badLang.Validate(); err == nil {
		t.Fatal("expected Validate error for invalid Lang")
	}
	badDet := DefaultConfig()
	badDet.Token, badDet.ChatID, badDet.DetectedLang = testToken, "1001", "de"
	if err := badDet.Validate(); err == nil {
		t.Fatal("expected Validate error for invalid DetectedLang")
	}
	// Empty Lang normalizes to "auto" on Validate.
	emptyLang := DefaultConfig()
	emptyLang.Token, emptyLang.ChatID, emptyLang.Lang = testToken, "1001", ""
	if err := emptyLang.Validate(); err != nil || emptyLang.Lang != "auto" {
		t.Fatalf("empty Lang validate = (%q, %v), want auto", emptyLang.Lang, err)
	}

	// DetectLanguage helper cases.
	for _, tc := range []struct {
		code string
		want string
	}{
		{"fa", "fa"},
		{"fa-IR", "fa"},
		{"FA_ir", "fa"},
		{"fa-AF", "fa"},
		{"en", "en"},
		{"en-US", "en"},
		{"de", "en"},
		{"ru", "en"},
		{"", "en"},
	} {
		if got := DetectLanguage(tc.code); got != tc.want {
			t.Errorf("DetectLanguage(%q) = %q, want %q", tc.code, got, tc.want)
		}
	}
}

func newI18nTestServer(t *testing.T) (*httptest.Server, *[]capturedCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []capturedCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		method := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		var p map[string]any
		_ = json.Unmarshal(raw, &p)
		mu.Lock()
		calls = append(calls, capturedCall{method: method, body: string(raw), params: p})
		mu.Unlock()
		switch method {
		case "sendMessage", "sendRichMessage":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 42}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	prev := APIBase
	APIBase = srv.URL
	t.Cleanup(func() { APIBase = prev; srv.Close() })
	return srv, &calls
}

type capturedCall struct {
	method string
	body   string
	params map[string]any
}

func callHTML(c capturedCall) string {
	if rm, ok := c.params["rich_message"].(map[string]any); ok {
		if h, ok := rm["html"].(string); ok && h != "" {
			return h
		}
	}
	if s, ok := c.params["text"].(string); ok {
		return s
	}
	return ""
}

func TestLanguageAutoDetection(t *testing.T) {
	prevCfg, prevState, prevStatus := ConfigPath, StatePath, StatusPath
	t.Cleanup(func() { ConfigPath, StatePath, StatusPath = prevCfg, prevState, prevStatus })
	dir := t.TempDir()
	ConfigPath = filepath.Join(dir, "telegram.json")
	StatePath = filepath.Join(dir, "telegram-state.json")
	StatusPath = filepath.Join(dir, "telegram-status.json")

	_, calls := newI18nTestServer(t)

	cfg := DefaultConfig()
	cfg.Token = testToken
	cfg.ChatID = "1001"
	cfg.Admins = []int64{1001}
	cfg.PremiumEmoji = "off"
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	n := New(dir, func(catalog.TunnelConfig) bool { return true }, func(catalog.TunnelConfig) bool { return true })
	n.Host = "edge-1"
	n.reload()
	bot := NewBot(cfg.Token)
	ctx := context.Background()

	// 1. Unauthorized stranger with fa-IR gets Persian ID prompt without polluting DetectedLang.
	n.Handle(ctx, bot, Update{
		Message: &Message{Chat: Chat{ID: 9999}, From: &User{ID: 9999, LanguageCode: "fa-IR"}, Text: "/start"},
	})
	if len(*calls) != 1 || !strings.Contains(callHTML((*calls)[0]), "شناسه‌ی این چت") {
		t.Fatalf("expected Persian stranger reply, got %+v", *calls)
	}
	if got := n.cfg.DetectedLang; got != "" {
		t.Fatalf("unauthorized user mutated DetectedLang to %q", got)
	}
	*calls = nil

	// 2. Authorized user with fa-IR -> Persian + persisted DetectedLang="fa".
	n.Handle(ctx, bot, Update{
		Message: &Message{Chat: Chat{ID: 1001}, From: &User{ID: 1001, LanguageCode: "fa-IR"}, Text: "/manage"},
	})
	if len(*calls) != 1 || !strings.Contains(callHTML((*calls)[0]), "بخش مدیریت") || !strings.Contains((*calls)[0].body, "زبان: خودکار (فارسی)") {
		t.Fatalf("expected Persian manage menu for fa-IR, got %+v", *calls)
	}
	saved, err := LoadConfig()
	if err != nil || saved.Lang != "auto" || saved.DetectedLang != "fa" {
		t.Fatalf("expected persisted (auto, fa), got (%q, %q, %v)", saved.Lang, saved.DetectedLang, err)
	}
	fi1, _ := os.Stat(ConfigPath)
	*calls = nil

	// 3. Same language_code does NOT rewrite ConfigPath.
	time.Sleep(15 * time.Millisecond)
	n.Handle(ctx, bot, Update{
		Message: &Message{Chat: Chat{ID: 1001}, From: &User{ID: 1001, LanguageCode: "fa"}, Text: "/manage"},
	})
	fi2, _ := os.Stat(ConfigPath)
	if !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatalf("unchanged language_code rewrote config: %v -> %v", fi1.ModTime(), fi2.ModTime())
	}
	*calls = nil

	// 4. Empty language_code preserves previously detected Persian.
	n.Handle(ctx, bot, Update{
		Message: &Message{Chat: Chat{ID: 1001}, From: &User{ID: 1001}, Text: "/manage"},
	})
	if len(*calls) != 1 || !strings.Contains(callHTML((*calls)[0]), "بخش مدیریت") {
		t.Fatalf("empty language_code lost remembered Persian: %+v", *calls)
	}
	*calls = nil

	// 5. Authorized user with en-US and de -> English + persisted DetectedLang="en".
	for _, code := range []string{"en", "en-US", "de"} {
		n.Handle(ctx, bot, Update{
			Message: &Message{Chat: Chat{ID: 1001}, From: &User{ID: 1001, LanguageCode: code}, Text: "/manage"},
		})
		if len(*calls) != 1 || !strings.Contains(callHTML((*calls)[0]), "Management") || !strings.Contains((*calls)[0].body, "Language: Auto (English)") {
			t.Fatalf("code %q expected English manage menu, got %+v", code, *calls)
		}
		*calls = nil
	}
	saved, _ = LoadConfig()
	if saved.DetectedLang != "en" {
		t.Fatalf("expected DetectedLang=en after non-fa code, got %q", saved.DetectedLang)
	}
}

func TestManagementMenuLanguageSwitcherAndPersistence(t *testing.T) {
	prevCfg, prevState, prevStatus := ConfigPath, StatePath, StatusPath
	t.Cleanup(func() { ConfigPath, StatePath, StatusPath = prevCfg, prevState, prevStatus })
	dir := t.TempDir()
	ConfigPath = filepath.Join(dir, "telegram.json")
	StatePath = filepath.Join(dir, "telegram-state.json")
	StatusPath = filepath.Join(dir, "telegram-status.json")

	_, calls := newI18nTestServer(t)

	cfg := DefaultConfig()
	cfg.Token = testToken
	cfg.ChatID = "1001"
	cfg.Admins = []int64{1001}
	cfg.PremiumEmoji = "off"
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	n := New(dir, func(catalog.TunnelConfig) bool { return true }, func(catalog.TunnelConfig) bool { return true })
	n.Host = "edge-1"
	n.reload()
	bot := NewBot(cfg.Token)
	ctx := context.Background()

	// 1. Legacy "lg" callback (no colon) opens the language selector submenu with 3 options + Back.
	n.Handle(ctx, bot, Update{
		Callback: &Callback{ID: "cb-open", From: &User{ID: 1001, LanguageCode: "en-US"}, Message: &Message{MessageID: 42, Chat: Chat{ID: 1001}}, Data: "lg"},
	})
	if len(*calls) != 2 || (*calls)[0].method != "editMessageText" || (*calls)[1].method != "answerCallbackQuery" {
		t.Fatalf("expected single edit + callback ack, got %+v", *calls)
	}
	openBody := (*calls)[0].body
	for _, want := range []string{`"callback_data":"lang:en"`, `"callback_data":"lang:fa"`, `"callback_data":"lang:auto"`, `"callback_data":"mg:"`} {
		if !strings.Contains(openBody, want) {
			t.Fatalf("language selector missing %s in: %s", want, openBody)
		}
	}
	*calls = nil

	// 2. Selecting lang:fa persists override, edits same message immediately in Persian, and sends Persian toast.
	n.Handle(ctx, bot, Update{
		Callback: &Callback{ID: "cb-fa", From: &User{ID: 1001, LanguageCode: "en-US"}, Message: &Message{MessageID: 42, Chat: Chat{ID: 1001}}, Data: "lang:fa"},
	})
	if len(*calls) != 2 || (*calls)[0].method != "editMessageText" {
		t.Fatalf("lang:fa expected editMessageText + answerCallbackQuery, got %+v", *calls)
	}
	if !strings.Contains(callHTML((*calls)[0]), "زبان ربات") || !strings.Contains((*calls)[0].body, "خودکار (پیش‌فرض تلگرام)") {
		t.Fatalf("lang:fa did not re-render selector in Persian: %s", (*calls)[0].body)
	}
	if toast, _ := (*calls)[1].params["text"].(string); !strings.Contains(toast, "ذخیره شد") {
		t.Fatalf("lang:fa toast = %q, want Persian saved toast", toast)
	}
	if saved, _ := LoadConfig(); saved.Lang != "fa" || saved.DetectedLang != "en" {
		t.Fatalf("after lang:fa persisted=(%q, %q), want (fa, en)", saved.Lang, saved.DetectedLang)
	}
	*calls = nil

	// 3. Reloading a fresh Notifier preserves manual override even when Telegram sends en-US.
	n2 := New(dir, func(catalog.TunnelConfig) bool { return true }, func(catalog.TunnelConfig) bool { return true })
	n2.Host = "edge-1"
	n2.reload()
	n2.Handle(ctx, bot, Update{
		Message: &Message{Chat: Chat{ID: 1001}, From: &User{ID: 1001, LanguageCode: "en-US"}, Text: "/manage"},
	})
	if len(*calls) != 1 || !strings.Contains(callHTML((*calls)[0]), "بخش مدیریت") || !strings.Contains((*calls)[0].body, "زبان: فارسی") {
		t.Fatalf("manual fa override failed after reload: %+v", *calls)
	}
	*calls = nil

	// 4. Switching back to lang:auto restores remembered DetectedLang ("en") immediately!
	n2.Handle(ctx, bot, Update{
		Callback: &Callback{ID: "cb-auto", From: &User{ID: 1001}, Message: &Message{MessageID: 42, Chat: Chat{ID: 1001}}, Data: "lang:auto"},
	})
	if len(*calls) != 2 || (*calls)[0].method != "editMessageText" {
		t.Fatalf("lang:auto expected editMessageText + ack, got %+v", *calls)
	}
	if !strings.Contains(callHTML((*calls)[0]), "Bot Language") || !strings.Contains((*calls)[0].body, "Auto (Telegram Default)") {
		t.Fatalf("lang:auto did not restore English from DetectedLang: %s", (*calls)[0].body)
	}
	if toast, _ := (*calls)[1].params["text"].(string); !strings.Contains(toast, "Saved") {
		t.Fatalf("lang:auto toast = %q, want English saved toast", toast)
	}
	*calls = nil

	// 5. While in auto mode, a subsequent fa-IR update switches back to Persian immediately.
	n2.Handle(ctx, bot, Update{
		Message: &Message{Chat: Chat{ID: 1001}, From: &User{ID: 1001, LanguageCode: "fa-IR"}, Text: "/manage"},
	})
	if len(*calls) != 1 || !strings.Contains(callHTML((*calls)[0]), "بخش مدیریت") || !strings.Contains((*calls)[0].body, "زبان: خودکار (فارسی)") {
		t.Fatalf("auto mode did not switch back to Persian on fa-IR: %+v", *calls)
	}
	*calls = nil

	// 6. Selecting lang:en overrides fa-IR immediately.
	n2.Handle(ctx, bot, Update{
		Callback: &Callback{ID: "cb-en", From: &User{ID: 1001, LanguageCode: "fa-IR"}, Message: &Message{MessageID: 42, Chat: Chat{ID: 1001}}, Data: "lang:en"},
	})
	if !strings.Contains(callHTML((*calls)[0]), "Bot Language") {
		t.Fatalf("lang:en did not override fa-IR: %s", (*calls)[0].body)
	}
	if saved, _ := LoadConfig(); saved.Lang != "en" || saved.DetectedLang != "fa" {
		t.Fatalf("after lang:en persisted=(%q, %q), want (en, fa)", saved.Lang, saved.DetectedLang)
	}
}

func TestBackgroundNotificationsLanguageResolution(t *testing.T) {
	cases := []struct {
		name     string
		lang     string
		detected string
		wantFA   bool
	}{
		{"manual fa beats detected en", "fa", "en", true},
		{"manual en beats detected fa", "en", "fa", false},
		{"auto uses detected fa", "auto", "fa", true},
		{"auto uses detected en", "auto", "en", false},
		{"auto empty defaults to en", "auto", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, func(c *Config) {
				c.Lang = tc.lang
				c.DetectedLang = tc.detected
				c.Restart = true
				c.Down = true
				c.Failover = true
				c.Daily = true
				c.DailyAt = "08:00"
			}, kharej)
			r.n.reload()

			// Startup notice + daily report.
			r.n.Step()
			// Down alert.
			r.alive["kh443"] = false
			r.run(time.Minute)
			// Back-up alert.
			r.alive["kh443"] = true
			r.run(10 * time.Second)
			// Failover alert + Quota alert.
			r.n.Failover(kharej, true, "no answer from 10.77.1.1 for 45s")
			r.n.QuotaAlert(kharej, 10<<30, 10<<30)

			msgs := r.drain()
			if len(msgs) < 5 {
				t.Fatalf("expected >=5 proactive alerts, got %d: %q", len(msgs), msgs)
			}
			for i, m := range msgs {
				hasFA := persianRuneRE.MatchString(m)
				if hasFA != tc.wantFA {
					t.Errorf("alert[%d] hasFA=%v want %v: %q", i, hasFA, tc.wantFA, m)
				}
			}

			capText := formatBackupCaption(r.n.lang(), "kh-1", 2, 1024, 2048, true)
			if persianRuneRE.MatchString(capText) != tc.wantFA {
				t.Errorf("backup caption hasFA=%v want %v: %q", persianRuneRE.MatchString(capText), tc.wantFA, capText)
			}
		})
	}
}

func TestBilingualViewsNoMixedLabels(t *testing.T) {
	dir := t.TempDir()
	origCfg, origState, origStatus := ConfigPath, StatePath, StatusPath
	origTraffic, origLock, origRun := tunnel.TrafficDir, tunnel.LockDir, tunnel.Run
	t.Cleanup(func() {
		ConfigPath, StatePath, StatusPath = origCfg, origState, origStatus
		tunnel.TrafficDir, tunnel.LockDir, tunnel.Run = origTraffic, origLock, origRun
	})
	ConfigPath = filepath.Join(dir, "telegram.json")
	StatePath = filepath.Join(dir, "telegram-state.json")
	StatusPath = filepath.Join(dir, "telegram-status.json")
	tunnel.TrafficDir = filepath.Join(dir, "traffic")
	tunnel.LockDir = dir
	tunnel.Run = func(string, ...string) (string, error) { return "", nil }

	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	tc := catalog.TunnelConfig{
		Name: "t-edge", Role: "kharej", Method: "game-udp",
		LocalIP: "203.0.113.1", RemoteIP: "198.51.100.1", Port: 24001, QuotaGB: 100,
	}
	if err := tunnel.Save(st, &tc); err != nil {
		t.Fatal(err)
	}
	n := New(dir, func(catalog.TunnelConfig) bool { return true }, func(catalog.TunnelConfig) bool { return true })
	n.Host = "edge-1"
	n.Ping = func(catalog.TunnelConfig) tunnel.PingResult { return tunnel.PingResult{OK: true, RTTMs: 22} }

	// In English mode, NO view should leak Persian characters (except the intentional
	// native language option button "فارسی" in langView).
	n.mu.Lock()
	n.cfg.Lang = "en"
	n.cfg.DetectedLang = "en"
	n.cfg.Token = testToken
	n.cfg.ChatID = "1001"
	n.cfg.Admins = []int64{1001}
	n.mu.Unlock()

	enViews := map[string]View{
		"main":         n.mainView(1001),
		"status":       n.statusView(),
		"tunnel":       n.tunnelView("t-edge"),
		"report":       n.reportView(),
		"manage":       n.manageView(),
		"lang":         n.langView(),
		"backup":       n.backupView(),
		"admins":       n.adminsView(),
		"alerts":       n.alertsView(),
		"time":         n.timeView(),
		"server":       n.serverView(),
		"emoji":        n.emojiView(),
		"panelDirect":  n.panelDirectView(1001),
		"checking":     n.checkingView("en"),
		"startTimeout": n.startTimeoutView("en"),
	}
	for name, v := range enViews {
		if persianRuneRE.MatchString(v.RichHTML) {
			t.Errorf("en/%s RichHTML leaked Persian: %s", name, v.RichHTML)
		}
		if persianRuneRE.MatchString(v.Text) {
			t.Errorf("en/%s Text leaked Persian: %s", name, v.Text)
		}
	}

	// In Persian mode, key views' RichHTML must render Persian headings & labels.
	n.mu.Lock()
	n.cfg.Lang = "fa"
	n.cfg.DetectedLang = "fa"
	n.mu.Unlock()
	for name, want := range map[string]string{
		"backup": n.backupView().RichHTML,
		"admins": n.adminsView().RichHTML,
		"server": n.serverView().RichHTML,
		"manage": n.manageView().RichHTML,
		"lang":   n.langView().RichHTML,
	} {
		if !persianRuneRE.MatchString(want) {
			t.Errorf("fa/%s RichHTML missing Persian text: %s", name, want)
		}
	}
	// Check previously English-only labels in Persian RichHTML tables are now Persian.
	for _, want := range []string{"تانل‌ها", "مجموع Σ", "بکاپ خودکار"} {
		if !strings.Contains(n.backupView().RichHTML, want) {
			t.Errorf("fa/backup RichHTML missing %q: %s", want, n.backupView().RichHTML)
		}
	}
	for _, want := range []string{"شناسه کاربر", "نقش", "مالک"} {
		if !strings.Contains(n.adminsView().RichHTML, want) {
			t.Errorf("fa/admins RichHTML missing %q: %s", want, n.adminsView().RichHTML)
		}
	}
	for _, want := range []string{"نقش / نسخه", "آپتایم", "مسیر تلگرام", "مجموع ترافیک Σ"} {
		if !strings.Contains(n.serverView().RichHTML, want) {
			t.Errorf("fa/server RichHTML missing %q: %s", want, n.serverView().RichHTML)
		}
	}
}

func TestConcurrentLanguageObservationAndChange(t *testing.T) {
	prevCfg, prevState, prevStatus := ConfigPath, StatePath, StatusPath
	t.Cleanup(func() { ConfigPath, StatePath, StatusPath = prevCfg, prevState, prevStatus })
	dir := t.TempDir()
	ConfigPath = filepath.Join(dir, "telegram.json")
	StatePath = filepath.Join(dir, "telegram-state.json")
	StatusPath = filepath.Join(dir, "telegram-status.json")

	cfg := DefaultConfig()
	cfg.Token = testToken
	cfg.ChatID = "1001"
	cfg.Admins = []int64{1001}
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	n := New(dir, nil, nil)
	n.reload()

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 20 {
				if (i+j)%2 == 0 {
					n.observeUserLanguage(&User{ID: 1001, LanguageCode: "fa-IR"})
				} else {
					n.observeUserLanguage(&User{ID: 1001, LanguageCode: "en-US"})
				}
				_ = n.lang()
			}
		})
	}
	for range 2 {
		wg.Go(func() {
			for _, mode := range []string{"fa", "en", "auto", "fa", "auto"} {
				_ = n.change(func(c *Config) { c.Lang = mode })
				_ = n.lang()
			}
		})
	}
	wg.Wait()
}
