package webpanel

import (
	"net/http"
	"testing"

	"ctunnel/pkg/localproxy"
)

func fakeExtras(t *testing.T) (*int, *localproxy.Config) {
	t.Helper()
	hours, hour, minute := 0, 0, 0
	cfg := localproxy.Config{Type: localproxy.SOCKS5, BindScope: localproxy.BindLoopback}
	saved := []any{AutoRefreshHours, SetAutoRefresh, AutoRefreshSchedule, SetAutoRefreshAt, ProxyLoad, ProxyEnable, ProxyDisable, ProxyRunning}
	AutoRefreshHours = func() int { return hours }
	SetAutoRefresh = func(h int) error { hours = h; return nil }
	AutoRefreshSchedule = func() (int, int, int) { return hours, hour, minute }
	SetAutoRefreshAt = func(h, hr, min int) error {
		hours = h
		if h == 0 {
			hour, minute = 0, 0
		} else {
			hour, minute = hr, min
		}
		return nil
	}
	ProxyLoad = func() localproxy.Config { return cfg }
	ProxyEnable = func(c localproxy.Config) error { c.Enabled = true; cfg = c; return nil }
	ProxyDisable = func() error { cfg.Enabled = false; return nil }
	ProxyRunning = func() bool { return cfg.Enabled }
	t.Cleanup(func() {
		AutoRefreshHours = saved[0].(func() int)
		SetAutoRefresh = saved[1].(func(int) error)
		AutoRefreshSchedule = saved[2].(func() (int, int, int))
		SetAutoRefreshAt = saved[3].(func(int, int, int) error)
		ProxyLoad = saved[4].(func() localproxy.Config)
		ProxyEnable = saved[5].(func(localproxy.Config) error)
		ProxyDisable = saved[6].(func() error)
		ProxyRunning = saved[7].(func() bool)
	})
	return &hours, &cfg
}

func TestAutoRefreshSetsTheScheduleAndCountsDown(t *testing.T) {
	c, st, _ := setup(t)
	hours, _ := fakeExtras(t)
	c.login(st.PanelCode)
	if _, out := c.do("GET", "/api/auto-refresh", nil); out["hours"] != float64(0) || out["hour"] != float64(0) || out["minute"] != float64(0) || out["next"] != nil {
		t.Fatalf("off: %v", out)
	}
	res, out := c.do("POST", "/api/auto-refresh", map[string]any{"hours": 50})
	if res.StatusCode != http.StatusOK || *hours != 48 || out["hours"] != float64(48) || out["next"] == nil {
		t.Fatalf("set 50 (cron rounds to whole days): %d %v hours=%d", res.StatusCode, out, *hours)
	}
	// Setting an anchor hour and minute persists and is preserved when only hours changes.
	res, out = c.do("POST", "/api/auto-refresh", map[string]any{"hours": 24, "hour": 18, "minute": 45})
	if res.StatusCode != http.StatusOK || out["hours"] != float64(24) || out["hour"] != float64(18) || out["minute"] != float64(45) || out["next"] == nil {
		t.Fatalf("set 24h at 18:45: %d %v", res.StatusCode, out)
	}
	res, out = c.do("POST", "/api/auto-refresh", map[string]any{"hours": 6})
	if res.StatusCode != http.StatusOK || out["hours"] != float64(6) || out["hour"] != float64(18) || out["minute"] != float64(45) {
		t.Fatalf("changing hours should keep anchor time: %d %v", res.StatusCode, out)
	}
	for _, bad := range []map[string]any{
		{"hours": -1},
		{"hours": 721},
		{"hours": 24, "hour": -1, "minute": 0},
		{"hours": 24, "hour": 24, "minute": 0},
		{"hours": 24, "hour": 6, "minute": -1},
		{"hours": 24, "hour": 6, "minute": 60},
	} {
		if res, _ := c.do("POST", "/api/auto-refresh", bad); res.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad auto-refresh %v: got %d, want 400", bad, res.StatusCode)
		}
	}
}

func TestAutoRefreshLegacyOverrideDoesNotCallSchedule(t *testing.T) {
	c, st, _ := setup(t)
	savedH, savedS, savedHS, savedSS := AutoRefreshHours, SetAutoRefresh, AutoRefreshSchedule, SetAutoRefreshAt
	hours := 0
	AutoRefreshSchedule, SetAutoRefreshAt = nil, nil
	AutoRefreshHours = func() int { return hours }
	SetAutoRefresh = func(h int) error { hours = h; return nil }
	t.Cleanup(func() {
		AutoRefreshHours, SetAutoRefresh, AutoRefreshSchedule, SetAutoRefreshAt = savedH, savedS, savedHS, savedSS
	})
	c.login(st.PanelCode)
	res, out := c.do("POST", "/api/auto-refresh", map[string]any{"hours": 12, "hour": 6, "minute": 30})
	if res.StatusCode != http.StatusOK || hours != 12 || out["hours"] != float64(12) || out["hour"] != float64(0) || out["minute"] != float64(0) {
		t.Fatalf("legacy override: %d %v hours=%d", res.StatusCode, out, hours)
	}
}

func TestProxyCardEnablesKeepsPasswordAndDisables(t *testing.T) {
	c, st, _ := setup(t)
	_, cfg := fakeExtras(t)
	c.login(st.PanelCode)
	res, out := c.do("POST", "/api/proxy", map[string]any{"enabled": true, "type": "socks5", "port": 10800, "username": "u", "password": "p"})
	if res.StatusCode != http.StatusOK || out["running"] != true || out["has_password"] != true ||
		out["password"] != nil || out["bind_scope"] != string(localproxy.BindLoopback) {
		t.Fatalf("enable: %d %v", res.StatusCode, out)
	}
	// Saving again with the same username and no password keeps the password.
	c.do("POST", "/api/proxy", map[string]any{"enabled": true, "type": "http", "port": 8080, "username": "u"})
	if cfg.Password != "p" || cfg.Type != localproxy.HTTP || cfg.Port != 8080 {
		t.Fatalf("password not kept: %+v", *cfg)
	}
	if res, _ := c.do("POST", "/api/proxy", map[string]any{"enabled": true, "type": "socks5", "port": 10800, "username": "other"}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("new username without a password: %d", res.StatusCode)
	}
	for _, bad := range []map[string]any{
		{},
		{"enabled": true, "type": "ftp", "port": 1},
		{"enabled": true, "type": "socks5", "port": 70000},
		{"enabled": true, "type": "socks5", "port": 10800, "bind_scope": ""},
		{"enabled": true, "type": "socks5", "port": 10800, "bind_scope": "public"},
	} {
		if res, _ := c.do("POST", "/api/proxy", bad); res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%v accepted", bad)
		}
	}
	if _, out := c.do("POST", "/api/proxy", map[string]any{"enabled": false}); out["enabled"] != false || cfg.Enabled {
		t.Fatalf("disable: %v", out)
	}
}

func TestProxyScopeIsPreservedByOlderClients(t *testing.T) {
	c, st, _ := setup(t)
	_, cfg := fakeExtras(t)
	cfg.BindScope = "" // Configuration saved before bind_scope was added.
	c.login(st.PanelCode)
	if _, out := c.do("GET", "/api/proxy", nil); out["bind_scope"] != string(localproxy.BindTunnel) {
		t.Fatalf("legacy scope: %v", out)
	}
	request := map[string]any{"enabled": true, "type": "socks5", "port": 10800}
	if res, out := c.do("POST", "/api/proxy", request); res.StatusCode != http.StatusOK || out["bind_scope"] != string(localproxy.BindTunnel) {
		t.Fatalf("legacy save: %d %v", res.StatusCode, out)
	}
	request["bind_scope"] = localproxy.BindLoopback
	if res, out := c.do("POST", "/api/proxy", request); res.StatusCode != http.StatusOK || out["bind_scope"] != string(localproxy.BindLoopback) {
		t.Fatalf("explicit scope: %d %v", res.StatusCode, out)
	}
	delete(request, "bind_scope")
	if res, out := c.do("POST", "/api/proxy", request); res.StatusCode != http.StatusOK || out["bind_scope"] != string(localproxy.BindLoopback) {
		t.Fatalf("older client changed the selected scope: %d %v", res.StatusCode, out)
	}
	c.csrf = ""
	request["bind_scope"] = localproxy.BindTunnel
	if res, _ := c.do("POST", "/api/proxy", request); res.StatusCode != http.StatusForbidden || cfg.BindScope != localproxy.BindLoopback {
		t.Fatalf("save without CSRF token: %d", res.StatusCode)
	}
}

func TestExtrasNeedSignIn(t *testing.T) {
	c, _, _ := setup(t)
	fakeExtras(t)
	for _, p := range []string{"/api/auto-refresh", "/api/proxy"} {
		if res, _ := c.do("GET", p, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s without sign-in: %d", p, res.StatusCode)
		}
	}
}
