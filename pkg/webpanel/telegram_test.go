package webpanel

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/notify"
)

const tgToken = "123456789:AAEexampleexampleexampleexample123"

func moveTelegramFiles(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	oc, os, ot := notify.ConfigPath, notify.StatePath, notify.StatusPath
	notify.ConfigPath, notify.StatePath, notify.StatusPath = filepath.Join(dir, "tg.json"), filepath.Join(dir, "tg-state.json"), filepath.Join(dir, "tg-status.json")
	t.Cleanup(func() { notify.ConfigPath, notify.StatePath, notify.StatusPath = oc, os, ot })
}

func TestTelegramSettingsNeverShowTheToken(t *testing.T) {
	moveTelegramFiles(t)
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	res, body := c.do("POST", "/api/telegram", map[string]any{"token": tgToken, "chat_id": "424242", "down": true, "daily": true, "daily_at": "08:15", "lang": "en"})
	if res.StatusCode != http.StatusOK || body["token"] != "123456789:…e123" || body["chat_id"] != "424242" || body["daily_at"] != "08:15" || body["lang"] != "en" {
		t.Fatalf("save: %d %v", res.StatusCode, body)
	}
	_, body = c.do("GET", "/api/telegram", nil)
	if strings.Contains(mustJSON(body), "AAEexample") {
		t.Fatalf("the token reached the panel: %v", body)
	}
	// Saving with an empty token keeps it.
	c.do("POST", "/api/telegram", map[string]any{"token": "", "chat_id": "-100123", "down": false, "daily_at": "09:00"})
	if cfg, _ := notify.LoadConfig(); cfg.Token != tgToken || cfg.ChatID != "-100123" || cfg.Down {
		t.Fatalf("after a save without the token: %+v", cfg)
	}
	if res, _ := c.do("POST", "/api/telegram", map[string]any{"token": "bad", "chat_id": "1"}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a bad token was accepted: %d", res.StatusCode)
	}
	c.do("POST", "/api/telegram", map[string]any{"remove": true})
	if cfg, _ := notify.LoadConfig(); cfg.Token != "" || cfg.ChatID != "" {
		t.Fatalf("not removed: %+v", cfg)
	}
}

func TestTelegramWorksOnAnIranServer(t *testing.T) {
	moveTelegramFiles(t)
	c, st, _ := setup(t)
	st.Tunnels = []catalog.TunnelConfig{{Name: "ir1", Role: "iran", Method: "gre"}}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	c.login(st.PanelCode)
	_, body := c.do("GET", "/api/telegram", nil)
	if body["iran"] != true {
		t.Fatalf("not seen as Iran: %v", body)
	}
	if res, _ := c.do("POST", "/api/telegram", map[string]any{"token": tgToken, "chat_id": "1", "lang": "fa"}); res.StatusCode != http.StatusOK {
		t.Fatalf("Iran could not save alerts: %d", res.StatusCode)
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestTelegramPanelLinkAndSessionStrict30MinuteExpiry(t *testing.T) {
	moveTelegramFiles(t)
	c, st, _ := setup(t)

	cfg := notify.DefaultConfig()
	cfg.Token = tgToken
	cfg.ChatID = "1001"
	cfg.Admins = []int64{1001, 2002}
	if err := notify.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	t0 := time.Unix(1760000000, 0)
	now := t0
	c.server.tgSessions.setNow(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})
	setNow := func(ts time.Time) {
		mu.Lock()
		now = ts
		mu.Unlock()
	}

	tok := notify.SignPanelLoginToken(tgToken, 2002, t0, notify.DefaultPanelTokenTTL)
	if tok == "" {
		t.Fatal("failed to mint panel login token")
	}

	// 1. Works at t+0 via POST /api/auth/telegram and creates a session capped at 30m.
	res, body := c.do("POST", "/api/auth/telegram", map[string]string{"token": tok})
	if res.StatusCode != http.StatusOK || body["ok"] != true || len(res.Cookies()) == 0 {
		t.Fatalf("t+0 auth failed: %d %v", res.StatusCode, body)
	}
	sess0 := res.Cookies()[0]
	if sess0.MaxAge != int(notify.DefaultPanelTokenTTL.Seconds()) {
		t.Fatalf("t+0 cookie MaxAge = %d, want %d", sess0.MaxAge, int(notify.DefaultPanelTokenTTL.Seconds()))
	}
	if c.server.tgSessions.count() != 1 {
		t.Fatalf("expected 1 active tg session, got %d", c.server.tgSessions.count())
	}

	// 2. Works at t+29m50s via GET ?tg_token=..., and session MaxAge is capped at remaining 10s (NOT 7 days!).
	setNow(t0.Add(29*time.Minute + 50*time.Second))
	req, _ := http.NewRequest("GET", c.base+"/?tg_token="+tok, nil)
	qRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	qRes.Body.Close()
	if qRes.StatusCode != http.StatusOK || len(qRes.Cookies()) == 0 {
		t.Fatalf("t+29m50s query auth failed: %d cookies=%d", qRes.StatusCode, len(qRes.Cookies()))
	}
	sess29 := qRes.Cookies()[0]
	if sess29.MaxAge != 10 {
		t.Fatalf("t+29m50s cookie MaxAge = %d, want 10 (capped at 30m boundary)", sess29.MaxAge)
	}

	// Session works at t+29m59s.
	setNow(t0.Add(29*time.Minute + 59*time.Second))
	c.cookie = sess29
	if ovRes, _ := c.do("GET", "/api/overview", nil); ovRes.StatusCode != http.StatusOK {
		t.Fatalf("t+29m59s overview with tg session failed: %d", ovRes.StatusCode)
	}

	// 3. At t+30m01s, BOTH the session created at t+29m50s AND the session from t+0 expire and are purged!
	setNow(t0.Add(30*time.Minute + time.Second))
	if ovRes, _ := c.do("GET", "/api/overview", nil); ovRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("t+30m01s expired tg session accepted on /api/overview: %d", ovRes.StatusCode)
	}
	_, sessOut := c.do("GET", "/api/session", nil)
	if sessOut["authenticated"] != false {
		t.Fatalf("t+30m01s /api/session authenticated=%v, want false", sessOut["authenticated"])
	}
	c.cookie = sess0
	if ovRes, _ := c.do("GET", "/api/overview", nil); ovRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("t+30m01s expired t+0 tg session accepted: %d", ovRes.StatusCode)
	}
	if cnt := c.server.tgSessions.count(); cnt != 0 {
		t.Fatalf("expected expired tg sessions to be purged automatically, remaining=%d", cnt)
	}

	// 4. Link is strictly REJECTED after 30 minutes (t+30m01s and t+31m) on API and browser GET routes,
	// and clears any previously valid cookie rather than reusing it.
	for _, after := range []time.Duration{30*time.Minute + time.Second, 31 * time.Minute} {
		// Re-authenticate with panel code before each round so the 5-attempt IP rate limiter resets.
		c.cookie = nil
		c.login(st.PanelCode)
		oldCookie := c.cookie
		setNow(t0.Add(after))
		// API POST
		c.cookie = oldCookie
		apiRes, apiBody := c.do("POST", "/api/auth/telegram", map[string]string{"token": tok})
		if apiRes.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expired token at +%v accepted by API: %d", after, apiRes.StatusCode)
		}
		if errMsg, _ := apiBody["error"].(string); !strings.Contains(strings.ToLower(errMsg), "expired") {
			t.Fatalf("expected clear expired-link error from API, got: %v", apiBody)
		}
		cleared := false
		for _, ck := range apiRes.Cookies() {
			if ck.MaxAge < 0 {
				cleared = true
			}
		}
		if !cleared {
			t.Fatalf("expected API rejection to clear existing session cookie")
		}

		// Browser GET /?tg_token=... and /tg-login?tg_token=...
		for _, path := range []string{"/?tg_token=" + tok, "/tg-login?tg_token=" + tok} {
			gReq, _ := http.NewRequest("GET", c.base+path, nil)
			gReq.AddCookie(oldCookie)
			gRes, err := http.DefaultClient.Do(gReq)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(gRes.Body)
			gRes.Body.Close()
			if gRes.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expired token at +%v accepted by %s: %d", after, path, gRes.StatusCode)
			}
			if !strings.Contains(strings.ToLower(string(raw)), "expired") {
				t.Fatalf("expected clear expired-link message from %s, got: %s", path, string(raw))
			}
			clearedGET := false
			for _, ck := range gRes.Cookies() {
				if ck.MaxAge < 0 {
					clearedGET = true
				}
			}
			if !clearedGET {
				t.Fatalf("expected %s rejection to clear existing session cookie", path)
			}
		}
	}
}
