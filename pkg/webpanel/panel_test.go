package webpanel

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/notify"
	"ctunnel/pkg/tunnel"
)

type client struct {
	t      *testing.T
	base   string
	cookie *http.Cookie
	csrf   string
	server *Server
}

func (c *client) do(method, path string, body any) (*http.Response, map[string]any) {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func setup(t *testing.T) (*client, *catalog.Store, *[]string) {
	var calls []string
	orig := tunnel.Run
	tunnel.Run = func(name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return "inactive", errors.New("inactive")
		}
		return "active", nil
	}
	t.Cleanup(func() { tunnel.Run = orig })
	dir := t.TempDir()
	origTraffic, origLock := tunnel.TrafficDir, tunnel.LockDir
	origTG := notify.ConfigPath
	tunnel.TrafficDir = filepath.Join(dir, "traffic")
	tunnel.LockDir = dir
	notify.ConfigPath = filepath.Join(dir, "telegram.json")
	t.Cleanup(func() {
		tunnel.TrafficDir, tunnel.LockDir = origTraffic, origLock
		notify.ConfigPath = origTG
	})
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &client{t: t, base: ts.URL + srv.config().BasePath, server: srv}, st, &calls
}

func (c *client) login(code string) {
	res, _ := c.do("POST", "/api/login", map[string]string{"code": code})
	if res.StatusCode != http.StatusOK {
		c.t.Fatalf("login: %d", res.StatusCode)
	}
	c.cookie = res.Cookies()[0]
	_, ov := c.do("GET", "/api/overview", nil)
	c.csrf, _ = ov["csrf_token"].(string)
}

func TestInlineHashNormalizesNewlines(t *testing.T) {
	doc := []byte("<style>a\r\nb</style>\r\n<script>c\r\nd</script>")
	for tag, body := range map[string]string{"style": "a\nb", "script": "c\nd"} {
		sum := sha256.Sum256([]byte(body))
		want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if got := hashInlineTag(doc, tag); got != want {
			t.Errorf("%s hash = %s, want %s", tag, got, want)
		}
	}
}

func TestAuthRequired(t *testing.T) {
	c, _, _ := setup(t)
	res, _ := c.do("GET", "/api/overview", nil)
	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("status %d, headers %v", res.StatusCode, res.Header)
	}
	res, _ = c.do("POST", "/api/login", map[string]string{"code": "wrong"})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", res.StatusCode)
	}
}

func TestLoginCookieIsolationAndLegacyCookies(t *testing.T) {
	c, st, _ := setup(t)
	var names []string
	for _, target := range []string{"http://panel.test:6969", "https://panel.test:6969", "http://panel.test:8443"} {
		req := httptest.NewRequest("POST", target+c.server.config().BasePath+"/api/login", strings.NewReader(`{"code":"`+st.PanelCode+`"}`))
		req.Header.Set("Content-Type", "application/json")
		if strings.HasPrefix(target, "https:") {
			req.TLS = &tls.ConnectionState{}
		}
		out := httptest.NewRecorder()
		c.server.Handler().ServeHTTP(out, req)
		cookies := out.Result().Cookies()
		if out.Code != http.StatusOK || len(cookies) != 1 {
			t.Fatalf("login %s: status=%d cookies=%v", target, out.Code, cookies)
		}
		cookie := cookies[0]
		if cookie.Name == "ct_session" || cookie.Name != panelCookieName(req, c.server.config().BasePath) || !cookie.HttpOnly || cookie.Secure != (req.TLS != nil) || cookie.SameSite != http.SameSiteStrictMode {
			t.Fatalf("invalid session cookie: %+v", cookie)
		}
		for _, previous := range names {
			if cookie.Name == previous {
				t.Fatalf("session cookie shared by separate origins: %s", cookie.Name)
			}
		}
		names = append(names, cookie.Name)
		if cookie.Name == panelCookieName(req, "/panel-other") {
			t.Fatal("cookie name shared by different panel paths")
		}
		request := httptest.NewRequest("GET", target+c.server.config().BasePath+"/api/overview", nil)
		request.TLS = req.TLS
		request.AddCookie(&http.Cookie{Name: "ct_session", Value: "stale-legacy-session"})
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		c.server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("legacy cookie prevented authenticated overview: %d", response.Code)
		}
	}
}

func TestLogoutInvalidatesSession(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	old := c.cookie
	if res, _ := c.do("POST", "/api/logout", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	c.cookie = old
	if res, _ := c.do("GET", "/api/overview", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("logged-out cookie still accepted: %d", res.StatusCode)
	}
}

func TestLoginLimiterMapBounded(t *testing.T) {
	l := loginLimiter{fails: map[string]*failure{}}
	for i := 0; i < 10050; i++ {
		l.fail(strconv.Itoa(i))
	}
	if len(l.fails) > 10000 {
		t.Fatalf("login limiter map grew to %d", len(l.fails))
	}
}

func TestSecurityHeaders(t *testing.T) {
	c, _, _ := setup(t)
	res, _ := c.do("GET", "/", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("index: %d", res.StatusCode)
	}
	headers := res.Header
	for name, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	} {
		if got := headers.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	csp := headers.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'self' 'sha256-") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("weak CSP: %q", csp)
	}
}

func TestLoginLockout(t *testing.T) {
	c, st, _ := setup(t)
	for i := 0; i < loginFailures; i++ {
		c.do("POST", "/api/login", map[string]string{"code": "wrong"})
	}
	res, _ := c.do("POST", "/api/login", map[string]string{"code": st.PanelCode})
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected lockout, got %d", res.StatusCode)
	}
}

func TestCSRFRequiredForChanges(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	c.csrf = ""
	res, _ := c.do("POST", "/api/tunnels", map[string]any{"role": "iran", "method": "gre", "remote_ip": "203.0.113.5", "local_ip": "198.51.100.1"})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", res.StatusCode)
	}
}

func TestCreateTwoKharejAndDelete(t *testing.T) {
	c, st, calls := setup(t)
	c.login(st.PanelCode)
	for i, remote := range []string{"203.0.113.5", "203.0.113.6"} {
		res, out := c.do("POST", "/api/tunnels", map[string]any{
			"role": "iran", "method": "game-udp", "remote_ip": remote, "local_ip": "198.51.100.1",
			"ports": []string{[]string{"443", "8443"}[i]},
		})
		if res.StatusCode != http.StatusOK || out["ok"] != true || !strings.HasPrefix(out["setup_link"].(string), "ctunnel://") {
			t.Fatalf("create %d: %d %v", i, res.StatusCode, out)
		}
	}
	res, out := c.do("POST", "/api/tunnels", map[string]any{"role": "iran", "method": "gre", "remote_ip": "203.0.113.7", "local_ip": "198.51.100.1", "ports": []string{"443"}})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate forward port accepted: %v", out)
	}
	_, ov := c.do("GET", "/api/overview", nil)
	tunnels := ov["tunnels"].([]any)
	if len(tunnels) != 2 || tunnels[0].(map[string]any)["tun_local4"] == tunnels[1].(map[string]any)["tun_local4"] {
		t.Fatalf("overview: %v", tunnels)
	}
	if !strings.Contains(strings.Join(*calls, "\n"), "restart ctunnel-engine@ir-24001.service") {
		t.Fatalf("engine unit not started: %v", *calls)
	}
	res, _ = c.do("DELETE", "/api/tunnels/ir-24001", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	st2, _ := catalog.LoadStore(st.Dir)
	if len(st2.Tunnels) != 1 || st2.Tunnels[0].Name != "ir-24002" {
		t.Fatalf("after delete: %+v", st2.Tunnels)
	}
}

func TestImportLink(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	iran := catalog.TunnelConfig{Role: "iran", Method: "gre", LocalIP: "198.51.100.1", RemoteIP: "203.0.113.5"}
	if err := tunnel.Normalize(&iran, nil); err != nil {
		t.Fatal(err)
	}
	link, _ := catalog.EncodeSetupLink(iran)
	res, out := c.do("POST", "/api/import", map[string]string{"link": link})
	if res.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("import: %d %v", res.StatusCode, out)
	}
	st2, _ := catalog.LoadStore(st.Dir)
	if st2.Tunnels[0].Role != "kharej" || st2.Tunnels[0].TunLocal4 != iran.TunRemote4 {
		t.Fatalf("imported: %+v", st2.Tunnels[0])
	}
}

func TestProtectedStreamPairingAndOlderPanelUpdate(t *testing.T) {
	oldRun, oldLock := tunnel.Run, tunnel.LockDir
	tunnel.LockDir = t.TempDir()
	var restarts []string
	tunnel.Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "restart":
				restarts = append(restarts, args[1])
			case "is-active":
				return "inactive", errors.New("inactive")
			}
		}
		return "", nil
	}
	t.Cleanup(func() { tunnel.Run, tunnel.LockDir = oldRun, oldLock })

	dialer := NewServer(t.TempDir(), "")
	listener := NewServer(t.TempDir(), "")
	call := func(handler http.HandlerFunc, method, name string, payload map[string]any) map[string]any {
		t.Helper()
		var body bytes.Buffer
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, "/", &body)
		req.SetPathValue("name", name)
		rec := httptest.NewRecorder()
		handler(rec, req)
		var response map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("%s: decode response: %v", method, err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d, response %v", method, rec.Code, response)
		}
		return response
	}
	read := func(s *Server, name string) catalog.TunnelConfig {
		t.Helper()
		st, err := catalog.LoadStore(s.storeDir)
		if err != nil {
			t.Fatal(err)
		}
		tc, ok := st.Find(name)
		if !ok {
			t.Fatalf("tunnel %q was not stored", name)
		}
		return tc
	}
	const name = "kh-pair"
	payload := map[string]any{
		"name": name, "role": "kharej", "method": "wss", "reverse": true, "token": catalog.GenerateToken(),
		"local_ip": "198.51.100.10", "remote_ip": "203.0.113.9",
		"stream_tls": true, "stream_padding": 32, "stream_jitter_ms": 12, "stream_edge": "edge.example:443",
	}
	first := call(dialer.handleCreate, http.MethodPost, "", payload)
	if first["ok"] != false || first["pending_peer_identity"] != true || len(restarts) != 0 {
		t.Fatalf("dialer must wait for a listener: %v, restarts: %v", first, restarts)
	}
	if saved := read(dialer, name); !saved.StreamTLS || saved.StreamPin != "" {
		t.Fatalf("dialer was not saved pending identity: %+v", saved)
	}

	peer := call(listener.handleImport, http.MethodPost, "", map[string]any{"link": first["setup_link"]})
	if peer["ok"] != true || peer["stream_listener"] != true || len(restarts) != 1 {
		t.Fatalf("listener did not start: %v, restarts: %v", peer, restarts)
	}
	pin := read(listener, "ir-pair").StreamPin
	paired := call(dialer.handleImport, http.MethodPost, "", map[string]any{"link": peer["setup_link"]})
	if paired["ok"] != true || len(restarts) != 2 || pin == "" || read(dialer, name).StreamPin != pin {
		t.Fatalf("return link did not pair and start the dialer: %v, restarts: %v", paired, restarts)
	}

	payload["token"] = first["token"]
	delete(payload, "stream_tls")
	delete(payload, "stream_padding")
	delete(payload, "stream_jitter_ms")
	delete(payload, "stream_edge")
	if result := call(dialer.handleUpdate, http.MethodPut, name, payload); result["ok"] != true {
		t.Fatalf("older panel update could not restart the tunnel: %v", result)
	}
	if saved := read(dialer, name); !saved.StreamTLS || saved.StreamPin != pin || saved.StreamPadding != 32 || saved.StreamJitterMS != 12 || saved.StreamEdge != "edge.example:443" {
		t.Fatalf("older panel update changed saved protection: %+v", saved)
	}

	payload["stream_tls"] = true
	payload["stream_pin"] = strings.Repeat("a", 64)
	call(dialer.handleUpdate, http.MethodPut, name, payload)
	if saved := read(dialer, name); saved.StreamPin != pin {
		t.Fatal("an edit replaced the paired listener fingerprint")
	}
	payload["role"] = "iran" // The new listener needs its own identity.
	call(dialer.handleUpdate, http.MethodPut, name, payload)
	if saved := read(dialer, name); saved.StreamPin == "" || saved.StreamPin == pin {
		t.Fatal("the listener did not get its own identity")
	}
	payload["role"] = "kharej"
	if result := call(dialer.handleUpdate, http.MethodPut, name, payload); result["pending_peer_identity"] != true {
		t.Fatalf("the dialer reused an identity after switching roles: %v", result)
	}
	payload["stream_tls"] = false
	if result := call(dialer.handleUpdate, http.MethodPut, name, payload); result["ok"] != true {
		t.Fatalf("explicitly disabling stream encryption failed: %v", result)
	}
	if saved := read(dialer, name); saved.StreamTLS || saved.StreamPin != "" || saved.StreamPadding != 0 || saved.StreamJitterMS != 0 || saved.StreamEdge != "" {
		t.Fatalf("disabling stream encryption left protection fields: %+v", saved)
	}
}

func TestRealClientIPCreateAndEdit(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	body := map[string]any{"name": "ir-ip", "method": "tcp", "role": "iran", "local_ip": "198.51.100.1",
		"remote_ip": "203.0.113.2", "send_real_client_ip": true, "ports": []string{"9000=8443"}}
	res, out := c.do("POST", "/api/tunnels", body)
	if res.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("create: %d %v", res.StatusCode, out)
	}
	body["token"] = out["token"]
	check := func(want bool) {
		t.Helper()
		store, err := catalog.LoadStore(st.Dir)
		if err != nil {
			t.Fatal(err)
		}
		tc, ok := store.Find("ir-ip")
		if !ok || tc.SendRealClientIP != want {
			t.Fatalf("saved send_real_client_ip = %t, want %t", tc.SendRealClientIP, want)
		}
	}
	check(true)
	body["send_real_client_ip"] = false
	res, out = c.do("PUT", "/api/tunnels/ir-ip", body)
	if res.StatusCode != http.StatusOK || out["live_edit"] != true {
		t.Fatalf("single-option edit restarted the tunnel: %d %v", res.StatusCode, out)
	}
	check(false)
	body["send_real_client_ip"] = true
	res, out = c.do("PUT", "/api/tunnels/ir-ip", body)
	if res.StatusCode != http.StatusOK || out["live_edit"] != true {
		t.Fatalf("single-option enable: %d %v", res.StatusCode, out)
	}
	check(true)
	delete(body, "send_real_client_ip")
	res, out = c.do("PUT", "/api/tunnels/ir-ip", body)
	if res.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("older client update: %d %v", res.StatusCode, out)
	}
	check(true)
	body["method"] = "gre"
	res, _ = c.do("PUT", "/api/tunnels/ir-ip", body)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatal("accepted method change incompatible with saved opt-in")
	}
	check(true)
	body["send_real_client_ip"] = false
	res, out = c.do("PUT", "/api/tunnels/ir-ip", body)
	if res.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("explicit disable: %d %v", res.StatusCode, out)
	}
	check(false)
}
