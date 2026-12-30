package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/conntest"
	"ctunnel/pkg/notify"
	"ctunnel/pkg/tunnel"
)

const (
	testSecretHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testTGToken   = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
)

type fakeBackend struct {
	store             *catalog.Store
	createdCalls      int
	updatedCalls      int
	deletedCalls      int
	actionCalls       int
	restoreApplyCalls int
	lastExportPath    string
	lastConnSpec      conntest.VerifySpec
	panelPatchCalls   int
	tgPatchCalls      int
	tgSendTest        bool
	lastLogUnit       string
	lastLogLines      int
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		store: &catalog.Store{
			PanelPort: 6969,
			PanelCode: "super-secret-panel-code-999",
			Tunnels: []catalog.TunnelConfig{
				{
					Name:      "ir-atlas",
					Role:      "iran",
					Method:    catalog.MethodAtlas,
					Index:     1,
					LocalIP:   "1.2.3.4",
					RemoteIP:  "0.0.0.0",
					Port:      4430,
					Token:     testSecretHex,
					Reverse:   true,
					StreamTLS: true,
					StreamPin: strings.Repeat("a", 64),
					Ports:     []string{"443"},
					Profile:   catalog.ProfileAuto,
				},
			},
		},
	}
}

func (f *fakeBackend) SystemInfo() (SystemStatus, error) {
	return SystemStatus{
		Version:           "2.2.1",
		Hostname:          "ir-node-1",
		OS:                "Ubuntu 24.04 LTS",
		UptimeSec:         3600,
		Cores:             2,
		CPUPct:            12.5,
		MemUsed:           256 << 20,
		MemTotal:          1024 << 20,
		DiskUsed:          2 << 30,
		DiskTotal:         20 << 30,
		Load:              [3]float64{0.1, 0.2, 0.15},
		Services:          map[string]string{"panel": "active", "agent": "active", "proxy": "inactive"},
		TunnelCount:       len(f.store.Tunnels),
		ActiveTunnelCount: len(f.store.Tunnels),
	}, nil
}

func (f *fakeBackend) LoadStoreReadOnly() (*catalog.Store, error) {
	cp := *f.store
	cp.Tunnels = append([]catalog.TunnelConfig(nil), f.store.Tunnels...)
	return &cp, nil
}

func (f *fakeBackend) GetTunnelRuntime(tcs []catalog.TunnelConfig, includePing bool) []TunnelRuntime {
	out := make([]TunnelRuntime, len(tcs))
	up := uint64(600)
	for i, tc := range tcs {
		rt := TunnelRuntime{
			Unit:              tunnel.Unit(tc),
			Dev:               tunnel.Dev(tc.Name),
			Service:           "active",
			SubState:          "running",
			LinkUp:            true,
			Up:                true,
			ActiveMethod:      tc.Method,
			RxBytes:           1024,
			TxBytes:           2048,
			UptimeSec:         &up,
			L4Links:           2,
			EffectiveProfile:  "AUTO → TURBO",
			EffectiveGoMemLim: "256MiB",
			ActiveLanes:       []string{"ct-" + tc.Name + ".1"},
		}
		if includePing {
			rt.Ping = &tunnel.PingResult{OK: true, RTTMs: 42.3, JitterMs: 1.2, Probe: "l4-stream"}
		}
		out[i] = rt
	}
	return out
}

func (f *fakeBackend) TrafficStats(window string) (TrafficStatsResult, error) {
	if _, ok := trafficWindowMinutes[window]; !ok && window != "" {
		return TrafficStatsResult{}, os.ErrInvalid
	}
	if window == "" {
		window = "15m"
	}
	return TrafficStatsResult{
		Window:        window,
		TotalRxBytes:  1024,
		TotalTxBytes:  2048,
		LiveRxRateBps: 500,
		LiveTxRateBps: 800,
		Tunnels: []TunnelTrafficEntry{
			{Name: "ir-atlas", Method: "atlas", Role: "iran", RxBytes: 1024, TxBytes: 2048, RateValid: true, LiveRxBps: 500, LiveTxBps: 800},
		},
		History: []TrafficHistoryPoint{{EndMS: 1000, RxMbps: 1.5, TxMbps: 2.0}},
	}, nil
}

func (f *fakeBackend) CreateTunnel(tc catalog.TunnelConfig, start, dryRun bool) (TunnelPlanResult, error) {
	if !dryRun {
		f.createdCalls++
	}
	cand := tc
	if err := tunnel.Normalize(&cand, f.store.Tunnels); err != nil {
		return TunnelPlanResult{}, err
	}
	return TunnelPlanResult{
		DryRun:  dryRun,
		Applied: !dryRun,
		Started: !dryRun && start,
		Action:  "create",
		Unit:    tunnel.Unit(cand),
		Dev:     tunnel.Dev(cand.Name),
		Tunnel:  RedactTunnel(cand, false),
	}, nil
}

func (f *fakeBackend) UpdateTunnel(name string, patch TunnelPatch, dryRun bool) (TunnelPlanResult, error) {
	if !dryRun {
		f.updatedCalls++
	}
	old, ok := f.store.Find(name)
	if !ok {
		return TunnelPlanResult{}, os.ErrNotExist
	}
	cand, changes := applyTunnelPatch(old, patch)
	return TunnelPlanResult{
		DryRun:  dryRun,
		Applied: !dryRun,
		Started: !dryRun && patch.Restart,
		Action:  "update",
		Unit:    tunnel.Unit(cand),
		Dev:     tunnel.Dev(cand.Name),
		Tunnel:  RedactTunnel(cand, false),
		Changes: changes,
	}, nil
}

func (f *fakeBackend) TunnelAction(name, action string) (TunnelActionResult, error) {
	f.actionCalls++
	return TunnelActionResult{Name: name, Unit: "ctunnel-engine@" + name + ".service", Action: action, Service: "active"}, nil
}

func (f *fakeBackend) DeleteTunnel(name string) error {
	f.deletedCalls++
	return nil
}

func (f *fakeBackend) ConnectionTest(_ context.Context, spec conntest.VerifySpec) conntest.VerifyResult {
	f.lastConnSpec = spec
	return conntest.VerifyResult{
		OK:            true,
		Connected:     true,
		Method:        spec.Method,
		Stage:         "ok",
		Reason:        "verified with token=" + spec.Token, // ensure MCP scrubs echoed token
		RTTms:         23.4,
		JitterMs:      0.8,
		BytesVerified: 1280,
		EchoOK:        5,
		EchoTotal:     5,
		UDPVerified:   true,
	}
}

func (f *fakeBackend) KernelRoutes(_ string) (KernelRoutesResult, error) {
	return KernelRoutesResult{
		Interfaces: []KernelInterface{{Name: "ct-gre1", OperState: "UP", MTU: 1420}},
		Routes: []KernelRoute{
			{Family: "ipv4", Dst: "10.77.1.2/32", Dev: "ct-gre1", Protocol: "static", ProtoKind: "static"},
			{Family: "ipv4", Dst: "10.77.2.2/32", Dev: "ct-gre2", Protocol: "77", ProtoKind: "legacy_77"},
		},
		Summary: KernelRoutesSummary{
			InterfaceCount:      1,
			UpInterfaces:        1,
			StaticRoutes:        1,
			LegacyProto77Routes: 1,
			HasLegacyProto77:    true,
		},
	}, nil
}

func (f *fakeBackend) ServiceLogs(unit string, lines int) (ServiceLogsResult, error) {
	canon, err := ValidateUnitName(unit, nil)
	if err != nil {
		return ServiceLogsResult{}, err
	}
	f.lastLogUnit = canon
	f.lastLogLines = lines
	raw := "token=" + testSecretHex + " bot=" + testTGToken + " ok"
	return ServiceLogsResult{
		Unit:     canon,
		LinesReq: lines,
		Lines:    []string{RedactText(raw, testSecretHex, testTGToken)},
		Redacted: true,
	}, nil
}

func (f *fakeBackend) PanelStatus() (PanelStatusResult, error) {
	return PanelStatusResult{Service: "active", Port: 6969, BasePath: "/panel-abc123", Initialized: true}, nil
}

func (f *fakeBackend) PanelConfigure(patch PanelConfigPatch) (PanelStatusResult, error) {
	f.panelPatchCalls++
	res, _ := f.PanelStatus()
	if patch.Port != nil {
		res.Port = *patch.Port
	}
	return res, nil
}

func (f *fakeBackend) PanelServiceAction(action string) (string, error) {
	f.panelPatchCalls++
	return "active", nil
}

func (f *fakeBackend) PanelTempLink(ttl time.Duration) (TempLinkResult, error) {
	if ttl > 30*time.Minute {
		ttl = 30 * time.Minute
	}
	return TempLinkResult{URL: "http://1.2.3.4:6969/panel-abc123/?tg_token=signed", ExpiresAt: time.Now().Add(ttl), TTLSec: int(ttl.Seconds()), AdminID: 42}, nil
}

func (f *fakeBackend) TelegramStatus() (TelegramStatusResult, error) {
	return TelegramStatusResult{Configured: true, TokenMasked: "123456789:…ghij", ChatID: "42", Admins: []int64{42}, Lang: "en", AgentService: "active"}, nil
}

func (f *fakeBackend) TelegramConfigure(patch TelegramConfigPatch) (TelegramStatusResult, error) {
	f.tgPatchCalls++
	return f.TelegramStatus()
}

func (f *fakeBackend) TelegramRestart() (string, error) {
	f.tgPatchCalls++
	return "active", nil
}

func (f *fakeBackend) TelegramHealthCheck(_ context.Context, sendTest bool) (TelegramHealthResult, error) {
	f.tgSendTest = sendTest
	return TelegramHealthResult{Configured: true, AgentService: "active", BotReachable: true, BotUsername: "ctunnel_bot", TestSent: sendTest}, nil
}

func (f *fakeBackend) ExportBackup(outputPath string, _ bool) (BackupExportResult, error) {
	f.lastExportPath = outputPath
	return BackupExportResult{
		Format:      tunnel.BackupFormatV2,
		Version:     "2.2.1",
		TunnelCount: len(f.store.Tunnels),
		Tunnels:     []BackupTunnelSummary{{Name: "ir-atlas", Role: "iran", Method: "atlas", Reverse: true, TokenPreview: TokenPreview(testSecretHex)}},
		SHA256:      strings.Repeat("b", 64),
		WrittenPath: outputPath,
	}, nil
}

func (f *fakeBackend) RestoreBackup(data []byte, overwrite, dryRun bool) (BackupRestoreResult, error) {
	if _, err := tunnel.ParseBackup(data); err != nil {
		return BackupRestoreResult{}, err
	}
	if !dryRun {
		f.restoreApplyCalls++
	}
	return BackupRestoreResult{
		DryRun:      dryRun,
		Applied:     !dryRun,
		Format:      tunnel.BackupFormatV2,
		Created:     []string{"ir-new"},
		Overwritten: []string{},
		Skipped:     []string{},
		Failed:      []string{},
	}, nil
}

func (f *fakeBackend) CheckUpdate(_ context.Context) (UpdateCheckResult, error) {
	return UpdateCheckResult{Current: "2.2.1", Latest: "2.3.0", Repo: "CIAUB/C-Tunnel", UpdateAvailable: true, CheckedAt: time.Now()}, nil
}

func callTool(t *testing.T, s *Server, name string, args map[string]any) ToolCallResult {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	argBytes, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(ToolCallParams{Name: name, Arguments: argBytes})
	if err != nil {
		t.Fatal(err)
	}
	reqBytes, _ := json.Marshal(Request{
		JSONRPC: JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  "tools/call",
		Params:  params,
	})
	resp, send := s.HandleMessage(context.Background(), reqBytes)
	if !send || resp == nil {
		t.Fatalf("expected response for tool %s", name)
	}
	if resp.Error != nil {
		t.Fatalf("unexpected RPC error for tool %s: %+v", name, resp.Error)
	}
	res, ok := resp.Result.(ToolCallResult)
	if !ok {
		t.Fatalf("unexpected result type %T", resp.Result)
	}
	return res
}

func TestProtocolLifecycleAndErrors(t *testing.T) {
	s := NewServer(Options{Backend: newFakeBackend()})

	// Parse error
	resp, send := s.HandleMessage(context.Background(), []byte(`{bad json`))
	if !send || resp.Error == nil || resp.Error.Code != ErrParse {
		t.Fatalf("expected parse error -32700, got %+v", resp)
	}
	// Invalid request
	resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"1.0","id":1,"method":"ping"}`))
	if !send || resp.Error == nil || resp.Error.Code != ErrInvalidRequest {
		t.Fatalf("expected invalid request -32600, got %+v", resp)
	}
	// Unknown method
	resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"nope/method"}`))
	if !send || resp.Error == nil || resp.Error.Code != ErrMethodNotFound {
		t.Fatalf("expected method not found -32601, got %+v", resp)
	}
	// Invalid params
	resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}`))
	if !send || resp.Error == nil || resp.Error.Code != ErrInvalidParams {
		t.Fatalf("expected invalid params -32602, got %+v", resp)
	}
	// Notification gets no response
	resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if send || resp != nil {
		t.Fatalf("notification must not return response, got %+v", resp)
	}
	// Initialize (both 2024-11-05 and 2025-03-26)
	for _, ver := range []string{LegacyProtocolVersion, ProtocolVersion} {
		resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"`+ver+`"}}`))
		if !send || resp.Error != nil {
			t.Fatalf("initialize failed for %s: %+v", ver, resp)
		}
		initRes := resp.Result.(InitializeResult)
		if initRes.ProtocolVersion != ver {
			t.Fatalf("expected negotiated version %s, got %s", ver, initRes.ProtocolVersion)
		}
	}
	// Ping
	resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":"p1","method":"ping"}`))
	if !send || resp.Error != nil || string(resp.ID) != `"p1"` {
		t.Fatalf("ping failed: %+v", resp)
	}
}

func TestToolsSchemasAndCoverage(t *testing.T) {
	s := NewServer(Options{Backend: newFakeBackend()})
	tools := s.Tools()
	if len(tools) != 19 {
		t.Fatalf("expected 19 tools, got %d", len(tools))
	}
	seen := map[string]bool{}
	for _, tool := range tools {
		if tool.Name == "" || tool.Description == "" {
			t.Fatalf("tool missing name or description: %+v", tool)
		}
		if seen[tool.Name] {
			t.Fatalf("duplicate tool name: %s", tool.Name)
		}
		seen[tool.Name] = true
		if tool.InputSchema["type"] != "object" {
			t.Fatalf("tool %s schema type must be object", tool.Name)
		}
		props, ok := tool.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("tool %s missing properties map", tool.Name)
		}
		if reqRaw, ok := tool.InputSchema["required"].([]string); ok {
			for _, r := range reqRaw {
				if _, exists := props[r]; !exists {
					t.Fatalf("tool %s requires unknown property %q", tool.Name, r)
				}
			}
		}
	}
}

func TestToolsExecutionSafeguardsAndRedaction(t *testing.T) {
	fb := newFakeBackend()
	s := NewServer(Options{Backend: fb})

	// System status
	res := callTool(t, s, "ctunnel_system_status", nil)
	if res.IsError || !strings.Contains(res.Content[0].Text, "ir-node-1") {
		t.Fatalf("system status failed: %+v", res)
	}

	// Protocols catalog includes Atlas, Helios, Gaming (including game-kcp), FakeTCP, xGRE, WS/WSS/MUX, QUIC-DATAGRAM
	res = callTool(t, s, "ctunnel_list_protocols", map[string]any{"mode": "all"})
	txt := res.Content[0].Text
	for _, want := range []string{"C-Tunnel Originals", "atlas", "helios", "game-udp", "game-kcp", "faketcp", "xgre", "wsmux", "wssmux", "quic-datagram"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("protocols output missing %q", want)
		}
	}
	var protoResp struct {
		Count     int            `json:"count"`
		Protocols []ProtocolInfo `json:"protocols"`
	}
	if err := json.Unmarshal([]byte(txt), &protoResp); err != nil {
		t.Fatalf("decode protocols output: %v", err)
	}
	var foundGameKCP bool
	for _, p := range protoResp.Protocols {
		if p.Name == "game-kcp" {
			foundGameKCP = true
			if !p.ReverseAvailable || p.DirectAvailable || p.Family != "Gaming" || p.Group != "C-Tunnel Originals" || p.Legacy || !p.NeedsPort || !p.Userspace {
				t.Fatalf("unexpected game-kcp protocol metadata: %+v", p)
			}
		}
	}
	if !foundGameKCP {
		t.Fatalf("game-kcp missing from ctunnel_list_protocols")
	}

	// List & get tunnel redact secret token
	res = callTool(t, s, "ctunnel_list_tunnels", nil)
	if strings.Contains(res.Content[0].Text, testSecretHex) {
		t.Fatalf("list_tunnels leaked raw secret token")
	}
	res = callTool(t, s, "ctunnel_get_tunnel", map[string]any{"name": "ir-atlas", "include_ping": true})
	if res.IsError || strings.Contains(res.Content[0].Text, testSecretHex) || !strings.Contains(res.Content[0].Text, "256MiB") {
		t.Fatalf("get_tunnel unexpected result: %+v", res)
	}

	// Dry-run create & update do not mutate backend
	res = callTool(t, s, "ctunnel_create_tunnel", map[string]any{
		"name":     "ir-ws1",
		"role":     "iran",
		"method":   "wssmux",
		"local_ip": "1.2.3.4",
		"reverse":  true,
		"ports":    []string{"8443"},
		"token":    testSecretHex,
		"dry_run":  true,
	})
	if res.IsError || fb.createdCalls != 0 || strings.Contains(res.Content[0].Text, testSecretHex) {
		t.Fatalf("create dry_run failed or leaked secret: calls=%d res=%+v", fb.createdCalls, res)
	}
	res = callTool(t, s, "ctunnel_create_tunnel", map[string]any{
		"name":     "ir-gkcp",
		"role":     "iran",
		"method":   "game-kcp",
		"local_ip": "1.2.3.4",
		"reverse":  true,
		"ports":    []string{"27015"},
		"token":    testSecretHex,
		"dry_run":  true,
	})
	if res.IsError || fb.createdCalls != 0 || strings.Contains(res.Content[0].Text, testSecretHex) {
		t.Fatalf("game-kcp create dry_run failed or leaked secret: calls=%d res=%+v", fb.createdCalls, res)
	}
	res = callTool(t, s, "ctunnel_connection_test", map[string]any{
		"method": "game-kcp",
		"host":   "1.2.3.4",
		"port":   24049,
		"token":  testSecretHex,
	})
	if res.IsError || strings.Contains(res.Content[0].Text, testSecretHex) || fb.lastConnSpec.Method != "game-kcp" {
		t.Fatalf("game-kcp connection_test unexpected result: spec=%+v res=%+v", fb.lastConnSpec, res)
	}
	res = callTool(t, s, "ctunnel_update_tunnel", map[string]any{
		"name":    "ir-atlas",
		"profile": "hyper",
		"dry_run": true,
	})
	if res.IsError || fb.updatedCalls != 0 {
		t.Fatalf("update dry_run failed: calls=%d res=%+v", fb.updatedCalls, res)
	}

	// Delete confirm guard
	res = callTool(t, s, "ctunnel_delete_tunnel", map[string]any{"name": "ir-atlas", "confirm": false})
	if !res.IsError || fb.deletedCalls != 0 {
		t.Fatalf("delete without confirm must refuse")
	}
	res = callTool(t, s, "ctunnel_delete_tunnel", map[string]any{"name": "ir-atlas", "confirm": true})
	if res.IsError || fb.deletedCalls != 1 {
		t.Fatalf("delete with confirm=true failed: %+v", res)
	}

	// Setup link generate & parse redaction toggle
	gen := callTool(t, s, "ctunnel_setup_link_generate", map[string]any{"name": "ir-atlas"})
	if gen.IsError {
		t.Fatalf("setup_link_generate failed: %+v", gen)
	}
	var genOut map[string]any
	_ = json.Unmarshal([]byte(gen.Content[0].Text), &genOut)
	link := genOut["link"].(string)
	if !strings.HasPrefix(link, "ctunnel://v1_") {
		t.Fatalf("expected compact v1 link, got %s", link)
	}
	parsedRedacted := callTool(t, s, "ctunnel_setup_link_parse", map[string]any{"link": link})
	if parsedRedacted.IsError || strings.Contains(parsedRedacted.Content[0].Text, testSecretHex) {
		t.Fatalf("setup_link_parse leaked secret by default: %+v", parsedRedacted)
	}
	parsedRaw := callTool(t, s, "ctunnel_setup_link_parse", map[string]any{"link": link, "include_secret": true})
	if parsedRaw.IsError || !strings.Contains(parsedRaw.Content[0].Text, testSecretHex) {
		t.Fatalf("setup_link_parse failed to include secret when explicitly requested")
	}

	// Connection test scrubs echoed token
	ctRes := callTool(t, s, "ctunnel_connection_test", map[string]any{
		"method": "atlas",
		"host":   "1.2.3.4",
		"port":   4430,
		"token":  testSecretHex,
	})
	if ctRes.IsError || strings.Contains(ctRes.Content[0].Text, testSecretHex) || !strings.Contains(ctRes.Content[0].Text, `"udp_verified": true`) {
		t.Fatalf("connection_test unexpected result: %+v", ctRes)
	}

	// Kernel routes & redacted logs
	kr := callTool(t, s, "ctunnel_kernel_routes", nil)
	if kr.IsError || !strings.Contains(kr.Content[0].Text, "legacy_77") {
		t.Fatalf("kernel_routes unexpected result: %+v", kr)
	}
	lg := callTool(t, s, "ctunnel_service_logs", map[string]any{"unit": "panel", "lines": 50})
	if lg.IsError || strings.Contains(lg.Content[0].Text, testSecretHex) || strings.Contains(lg.Content[0].Text, testTGToken) {
		t.Fatalf("service_logs leaked secrets: %+v", lg)
	}

	// Backup restore defaults to dry_run=true and requires confirm=true for apply
	sampleBackup, _ := json.Marshal(tunnel.BackupFile{Format: tunnel.BackupFormatV2, Version: "2.2.1", Tunnels: []catalog.TunnelConfig{}})
	brDry := callTool(t, s, "ctunnel_backup_restore", map[string]any{"backup_json": string(sampleBackup)})
	if brDry.IsError || fb.restoreApplyCalls != 0 || !strings.Contains(brDry.Content[0].Text, `"dry_run": true`) {
		t.Fatalf("backup_restore default should be dry_run=true: %+v", brDry)
	}
	brRefused := callTool(t, s, "ctunnel_backup_restore", map[string]any{"backup_json": string(sampleBackup), "dry_run": false})
	if !brRefused.IsError || fb.restoreApplyCalls != 0 {
		t.Fatalf("backup_restore dry_run=false without confirm must refuse")
	}
	brOK := callTool(t, s, "ctunnel_backup_restore", map[string]any{"backup_json": string(sampleBackup), "dry_run": false, "confirm": true})
	if brOK.IsError || fb.restoreApplyCalls != 1 {
		t.Fatalf("backup_restore confirmed failed: %+v", brOK)
	}

	// Panel & Telegram & Update
	if r := callTool(t, s, "ctunnel_panel_manage", map[string]any{"action": "temp_link"}); r.IsError || !strings.Contains(r.Content[0].Text, "tg_token=") {
		t.Fatalf("panel temp_link failed: %+v", r)
	}
	if r := callTool(t, s, "ctunnel_telegram_bot", map[string]any{"action": "health_check"}); r.IsError || fb.tgSendTest {
		t.Fatalf("telegram health_check failed: %+v", r)
	}
	for _, tool := range s.Tools() {
		if tool.Name != "ctunnel_telegram_bot" {
			continue
		}
		props, _ := tool.InputSchema["properties"].(map[string]any)
		langSchema, _ := props["lang"].(map[string]any)
		enum, _ := langSchema["enum"].([]string)
		if strings.Join(enum, ",") != "auto,fa,en" {
			t.Fatalf("ctunnel_telegram_bot lang enum = %v, want [auto fa en]", enum)
		}
	}
	if r := callTool(t, s, "ctunnel_check_update", nil); r.IsError || !strings.Contains(r.Content[0].Text, "2.3.0") {
		t.Fatalf("check_update failed: %+v", r)
	}
}

func TestReadOnlyModeBlocksMutations(t *testing.T) {
	fb := newFakeBackend()
	s := NewServer(Options{Backend: fb, ReadOnly: true})

	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"ctunnel_create_tunnel", map[string]any{"role": "iran", "method": "atlas", "local_ip": "1.2.3.4", "reverse": true}},
		{"ctunnel_update_tunnel", map[string]any{"name": "ir-atlas", "profile": "eco"}},
		{"ctunnel_tunnel_action", map[string]any{"name": "ir-atlas", "action": "restart"}},
		{"ctunnel_delete_tunnel", map[string]any{"name": "ir-atlas", "confirm": true}},
		{"ctunnel_backup_restore", map[string]any{"backup_json": "{}", "dry_run": false, "confirm": true}},
		{"ctunnel_panel_manage", map[string]any{"action": "configure", "port": 7000}},
		{"ctunnel_panel_manage", map[string]any{"action": "temp_link"}},
		{"ctunnel_telegram_bot", map[string]any{"action": "configure", "lang": "en"}},
		{"ctunnel_telegram_bot", map[string]any{"action": "restart"}},
		{"ctunnel_telegram_bot", map[string]any{"action": "health_check", "send_test": true}},
		{"ctunnel_backup_export", map[string]any{"output_path": "/tmp/out.json"}},
	} {
		res := callTool(t, s, tc.name, tc.args)
		if !res.IsError || !strings.Contains(res.Content[0].Text, "read-only") {
			t.Fatalf("expected read-only refusal for %s(%v), got %+v", tc.name, tc.args, res)
		}
	}
	if fb.createdCalls != 0 || fb.updatedCalls != 0 || fb.actionCalls != 0 || fb.deletedCalls != 0 || fb.restoreApplyCalls != 0 || fb.panelPatchCalls != 0 || fb.tgPatchCalls != 0 || fb.lastExportPath != "" {
		t.Fatal("read-only mode allowed a mutating backend call")
	}

	// Read-only actions still succeed
	for _, okCall := range []struct {
		name string
		args map[string]any
	}{
		{"ctunnel_system_status", nil},
		{"ctunnel_list_tunnels", nil},
		{"ctunnel_panel_manage", map[string]any{"action": "status"}},
		{"ctunnel_telegram_bot", map[string]any{"action": "status"}},
		{"ctunnel_telegram_bot", map[string]any{"action": "health_check"}},
		{"ctunnel_backup_export", nil},
	} {
		if res := callTool(t, s, okCall.name, okCall.args); res.IsError {
			t.Fatalf("read-only call %s failed: %+v", okCall.name, res)
		}
	}
}

func TestResourcesAndPrompts(t *testing.T) {
	s := NewServer(Options{Backend: newFakeBackend()})

	// Resources
	resp, send := s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`))
	if !send || resp.Error != nil {
		t.Fatalf("resources/list failed: %+v", resp)
	}
	for _, uri := range []string{"ctunnel://status", "ctunnel://tunnels", "ctunnel://protocols", "ctunnel://traffic/summary"} {
		resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"`+uri+`"}}`))
		if !send || resp.Error != nil {
			t.Fatalf("resources/read %s failed: %+v", uri, resp)
		}
		m := resp.Result.(map[string]any)
		contents := m["contents"].([]ResourceContent)
		if len(contents) != 1 || strings.Contains(contents[0].Text, testSecretHex) {
			t.Fatalf("resource %s invalid or leaked secret", uri)
		}
	}
	resp, _ = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"ctunnel://missing"}}`))
	if resp.Error == nil || resp.Error.Code != ErrInvalidParams {
		t.Fatalf("expected invalid params for missing resource, got %+v", resp)
	}

	// Prompts
	resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"prompts/list"}`))
	if !send || resp.Error != nil {
		t.Fatalf("prompts/list failed: %+v", resp)
	}
	for _, p := range []string{
		`{"name":"diagnose_tunnel","arguments":{"name":"ir-atlas"}}`,
		`{"name":"setup_reverse_tunnel","arguments":{"method":"atlas","iran_ip":"1.2.3.4","kharej_ip":"5.6.7.8"}}`,
		`{"name":"audit_server_resources"}`,
	} {
		resp, send = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":`+p+`}`))
		if !send || resp.Error != nil {
			t.Fatalf("prompts/get %s failed: %+v", p, resp)
		}
	}
	resp, _ = s.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":6,"method":"prompts/get","params":{"name":"diagnose_tunnel","arguments":{"name":"../bad"}}}`))
	if resp.Error == nil || resp.Error.Code != ErrInvalidParams {
		t.Fatalf("expected prompt injection rejection, got %+v", resp)
	}
}

func TestValidationInjectionAndRedaction(t *testing.T) {
	badNames := []string{"", "../etc/passwd", "foo;id", "foo$(id)", "-leading", "a/b", strings.Repeat("a", 64)}
	for _, n := range badNames {
		if ValidateName(n) == nil {
			t.Fatalf("ValidateName should reject %q", n)
		}
	}
	for _, u := range []string{"sshd.service", "ctunnel-evil.service", "ctunnel@../bad.service", "ctunnel@a;b.service"} {
		if _, err := ValidateUnitName(u, nil); err == nil {
			t.Fatalf("ValidateUnitName should reject %q", u)
		}
	}
	for _, p := range []string{"", "../secret", "a/../../b", "bad\x00path", `a\b`} {
		if ValidateSafePath(p) == nil {
			t.Fatalf("ValidateSafePath should reject %q", p)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		if ValidatePort(port) == nil {
			t.Fatalf("ValidatePort should reject %d", port)
		}
	}

	raw := "SECRET=" + testSecretHex + "\n" +
		"Authorization: Bearer my-super-token\n" +
		"tg=" + testTGToken + "\n" +
		"-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG\n-----END PRIVATE KEY-----\n" +
		"link=ctunnel://v1_abcdef123456\n" +
		"panel_code=mycode123\n"
	clean := RedactText(raw, testSecretHex)
	for _, forbidden := range []string{testSecretHex, "my-super-token", testTGToken, "MIIEvgIBADANBgkqhkiG", "v1_abcdef123456", "mycode123"} {
		if strings.Contains(clean, forbidden) {
			t.Fatalf("RedactText failed to scrub %q from %q", forbidden, clean)
		}
	}
}

func TestServeStdioPureNDJSON(t *testing.T) {
	s := NewServer(Options{Backend: newFakeBackend()})
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{invalid`,
		"",
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := s.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio returned error: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected exactly 3 JSON-RPC response lines (notification silent), got %d: %q", len(lines), out.String())
	}
	for i, line := range lines {
		var r Response
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("line %d is not valid JSON-RPC: %v (%q)", i, err, line)
		}
		if r.JSONRPC != JSONRPCVersion {
			t.Fatalf("line %d missing jsonrpc 2.0", i)
		}
	}
}

func TestSystemBackendTempDirSafety(t *testing.T) {
	dir := t.TempDir()
	origTG := notify.ConfigPath
	origStatus := notify.StatusPath
	defer func() {
		notify.ConfigPath = origTG
		notify.StatusPath = origStatus
	}()
	notify.ConfigPath = filepath.Join(dir, "telegram.json")
	notify.StatusPath = filepath.Join(dir, "telegram-status.json")

	b := NewSystemBackend(dir)

	// Dry-run create must not create state.json
	plan, err := b.CreateTunnel(catalog.TunnelConfig{
		Name:      "ir-a1",
		Role:      "iran",
		Method:    catalog.MethodAtlas,
		LocalIP:   "1.2.3.4",
		Reverse:   true,
		Ports:     []string{"443"},
		StreamTLS: true,
	}, true, true)
	if err != nil {
		t.Fatalf("dry-run create failed: %v", err)
	}
	if !plan.DryRun || plan.Applied || plan.Tunnel.Token != "[REDACTED]" {
		t.Fatalf("unexpected dry-run plan: %+v", plan)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run create must not write state.json")
	}

	// Backup export writes 0600 file and returns redacted summary
	outFile := filepath.Join(dir, "backup.json")
	exp, err := b.ExportBackup(outFile, false)
	if err != nil {
		t.Fatalf("ExportBackup failed: %v", err)
	}
	if exp.WrittenPath != outFile || exp.SHA256 == "" {
		t.Fatalf("unexpected export result: %+v", exp)
	}
	fi, err := os.Stat(outFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup file must have mode 0600, got %v err=%v", fi.Mode().Perm(), err)
	}

	// PanelConfigure + PanelTempLink strictly <= 30 minutes
	if _, err := b.PanelConfigure(PanelConfigPatch{BasePath: ptr("/panel-mcp-test-123"), Domain: ptr("panel.example.com")}); err != nil {
		t.Fatalf("PanelConfigure failed: %v", err)
	}
	if _, err := b.TelegramConfigure(TelegramConfigPatch{
		Token:     ptr(testTGToken),
		Admins:    []int64{123456},
		HasAdmins: true,
		Lang:      ptr("en"),
	}); err != nil {
		t.Fatalf("TelegramConfigure failed: %v", err)
	}
	if autoRes, err := b.TelegramConfigure(TelegramConfigPatch{Lang: ptr("auto")}); err != nil || autoRes.Lang != "auto" {
		t.Fatalf("TelegramConfigure(auto) = (%+v, %v), want lang=auto", autoRes, err)
	}
	link, err := b.PanelTempLink(2 * time.Hour) // asks for 2h, must clamp to 30m
	if err != nil {
		t.Fatalf("PanelTempLink failed: %v", err)
	}
	if link.TTLSec != 1800 || !strings.Contains(link.URL, "tg_token=") || strings.Contains(link.URL, testTGToken) {
		t.Fatalf("unexpected PanelTempLink result: %+v", link)
	}
}

func TestEffectiveGoMemLimit(t *testing.T) {
	tests := []struct {
		name     string
		unit     string
		method   string
		envLine  string
		atlasLim uint64
		want     string
	}{
		{"engine-adaptive-default", "ctunnel-engine@ir-tcp.service", "tcp", "GOGC=80", 0, "adaptive"},
		{"engine-atlas-adaptive-no-status", "ctunnel-engine@ir-atlas.service", "atlas", "GOGC=80", 0, "adaptive"},
		{"engine-atlas-live-limit", "ctunnel-engine@ir-atlas.service", "atlas", "GOGC=80", 4096 << 20, "4096MiB"},
		{"engine-explicit-override", "ctunnel-engine@ir-tcp.service", "tcp", "GOGC=80 GOMEMLIMIT=1GiB", 0, "1GiB"},
		{"engine-explicit-off", "ctunnel-engine@ir-tcp.service", "tcp", "GOMEMLIMIT=off", 0, "off"},
		{"panel-default", "ctunnel-panel.service", "", "", 0, "128MiB"},
		{"agent-default", "ctunnel-agent.service", "", "", 0, "96MiB"},
		{"proxy-default", "ctunnel-proxy.service", "", "", 0, "96MiB"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveGoMemLimit(tc.unit, tc.method, tc.envLine, tc.atlasLim); got != tc.want {
				t.Fatalf("effectiveGoMemLimit(%q, %q, %q, %d) = %q, want %q",
					tc.unit, tc.method, tc.envLine, tc.atlasLim, got, tc.want)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }
