package webpanel

import (
	"strings"
	"testing"

	"ctunnel/pkg/conntest"
)

func TestConnectionTestScopesAndDeployment(t *testing.T) {
	for _, mode := range []string{"new", "v2", "2"} {
		if _, err := resolveTestMethods(methodTestRequest{Mode: mode}); err == nil {
			t.Errorf("accepted retired scope %s", mode)
		}
	}
	for _, m := range []string{"tcp", "direct+tcp", "game-kcp", "pck", "direct+ws", "direct+gre"} {
		row := conntest.Result{Method: m, Mode: "DIRECT", Sent: conntest.Probes, Received: conntest.Probes, DownMbps: 12, UpMbps: 15}
		if _, ok := chooseBest([]conntest.Result{row}); ok {
			t.Errorf("accepted direct deployment of %s", m)
		}
	}
}

func TestOnlyRestoreAllowsLegacyDirectL4(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	tc := map[string]any{"name": "old", "method": "tcp", "role": "iran", "local_ip": "198.51.100.1", "remote_ip": "203.0.113.2", "reverse": false}
	check := func(method, path string, body any, status int) map[string]any {
		t.Helper()
		res, out := c.do(method, path, body)
		if res.StatusCode != status {
			t.Fatalf("%s %s: %d want %d (%v)", method, path, res.StatusCode, status, out["error"])
		}
		return out
	}
	check("POST", "/api/tunnels", tc, 400)
	tc["direct_l4"] = true
	check("POST", "/api/tunnels", tc, 400)
	out := check("POST", "/api/backup/restore", map[string]any{"format": "ctunnel-backup/2", "tunnels": []any{tc}}, 200)
	warnings := out["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "Legacy Direct L4") {
		t.Fatal("restore did not warn about legacy direction")
	}
	rows := check("GET", "/api/overview", nil, 200)["tunnels"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["legacy_direct_l4"] != true {
		t.Fatal("missing legacy label")
	}
	for _, op := range []string{"stop", "start", "restart"} {
		check("POST", "/api/tunnels/old/"+op, nil, 200)
	}
	tc["method"] = "tcpmux"
	check("PUT", "/api/tunnels/old", tc, 400)
	check("DELETE", "/api/tunnels/old", nil, 200)
	tc["method"] = "stealth-tcp"
	delete(tc, "direct_l4")
	tc["no_interface"] = true
	check("POST", "/api/tunnels", tc, 400)
	tc["reverse"] = true
	check("POST", "/api/tunnels", tc, 200)
	tc["reverse"] = false
	check("PUT", "/api/tunnels/old", tc, 400)
}
