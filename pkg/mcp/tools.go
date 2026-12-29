package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/conntest"
	"ctunnel/pkg/notify"
	"ctunnel/pkg/tunnel"
)

type toolDef struct {
	tool     Tool
	mutating bool
	handler  func(ctx context.Context, s *Server, raw json.RawMessage) ToolCallResult
}

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("invalid arguments: trailing data")
	}
	return nil
}

func objectSchema(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	schema := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

// ProtocolInfo describes a C-Tunnel transport method for MCP discovery.
type ProtocolInfo struct {
	ID                  int      `json:"id"`
	Name                string   `json:"name"`
	Title               string   `json:"title"`
	Summary             string   `json:"summary,omitempty"`
	Family              string   `json:"family"`
	Group               string   `json:"group"`
	OverheadBytes       int      `json:"overhead_bytes"`
	DirectAvailable     bool     `json:"direct_available"`
	ReverseAvailable    bool     `json:"reverse_available"`
	NeedsPort           bool     `json:"needs_port"`
	SupportsFOU         bool     `json:"supports_fou"`
	SupportsFRP         bool     `json:"supports_frp"`
	SupportsLanes       bool     `json:"supports_lanes"`
	SupportsNoInterface bool     `json:"supports_no_interface"`
	RequiresPinnedTLS   bool     `json:"requires_pinned_tls"`
	IPv6Underlay        bool     `json:"ipv6_underlay"`
	Userspace           bool     `json:"userspace"`
	MikroTik            bool     `json:"mikrotik"`
	Legacy              bool     `json:"legacy"`
	RequiredParams      []string `json:"required_params"`
}

func buildProtocolCatalog(includeLegacy bool, familyFilter, modeFilter string) []ProtocolInfo {
	fam := strings.ToLower(strings.TrimSpace(familyFilter))
	mode := strings.ToLower(strings.TrimSpace(modeFilter))
	if mode == "" {
		mode = "all"
	}
	out := make([]ProtocolInfo, 0, len(catalog.Methods))
	for _, m := range catalog.Methods {
		if m.Legacy && !includeLegacy {
			continue
		}
		dirAvail := m.Available(false)
		revAvail := m.Available(true)
		switch mode {
		case "direct":
			if !dirAvail {
				continue
			}
		case "reverse":
			if !revAvail {
				continue
			}
		}
		group := string(m.Family)
		if m.Original() {
			group = "C-Tunnel Originals"
		}
		if fam != "" && !strings.EqualFold(string(m.Family), fam) && !strings.EqualFold(group, fam) {
			continue
		}
		req := []string{"role", "local_ip", "remote_ip (unless passive peer)"}
		if m.NeedsPort {
			req = append(req, "port")
		}
		if m.L4() {
			req = append(req, "ports (iran side)")
		}
		if m.RequiresPinnedTLS() {
			req = append(req, "stream_pin (dialer side)")
		}
		out = append(out, ProtocolInfo{
			ID:                  m.ID,
			Name:                m.Name,
			Title:               m.Title,
			Summary:             m.Summary,
			Family:              string(m.Family),
			Group:               group,
			OverheadBytes:       m.Overhead,
			DirectAvailable:     dirAvail,
			ReverseAvailable:    revAvail,
			NeedsPort:           m.NeedsPort,
			SupportsFOU:         m.SupportsFOU,
			SupportsFRP:         m.SupportsFRP,
			SupportsLanes:       m.SupportsLanes,
			SupportsNoInterface: m.SupportsNoInterface(),
			RequiresPinnedTLS:   m.RequiresPinnedTLS(),
			IPv6Underlay:        m.IPv6Underlay,
			Userspace:           m.Userspace,
			MikroTik:            m.MikroTik,
			Legacy:              m.Legacy,
			RequiredParams:      req,
		})
	}
	return out
}

func defaultTools() []toolDef {
	return []toolDef{
		{
			tool: Tool{
				Name:        "ctunnel_system_status",
				Description: "Inspect C-Tunnel version, OS, CPU/RAM/disk/swap/load, host IPs, systemd service states (panel/agent/proxy), and active tunnel counts.",
				InputSchema: objectSchema(nil),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct{}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				info, err := s.backend.SystemInfo()
				if err != nil {
					return errorResult(err.Error())
				}
				info.ReadOnly = s.readOnly
				return textResult(info)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_traffic_stats",
				Description: "Return server-wide cumulative RX/TX bytes, per-tunnel live rates and quotas, and historical traffic series across 5m|15m|6h|12h|24h|7d|30d.",
				InputSchema: objectSchema(map[string]any{
					"window": map[string]any{
						"type":        "string",
						"description": "Historical window to return.",
						"enum":        []string{"5m", "15m", "6h", "12h", "24h", "7d", "30d"},
						"default":     "15m",
					},
				}),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Window string `json:"window"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				stats, err := s.backend.TrafficStats(args.Window)
				if err != nil {
					return errorResult(err.Error())
				}
				return textResult(stats)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_list_protocols",
				Description: "List C-Tunnel's protocol catalog including C-Tunnel Originals (Atlas, Helios, Gaming), FakeTCP, xGRE, WS/WSMux/WSS/WSSMux, QUIC-DATAGRAM, Direct/Reverse availability, ports, and required parameters.",
				InputSchema: objectSchema(map[string]any{
					"include_legacy": map[string]any{
						"type":        "boolean",
						"description": "Include deprecated legacy methods.",
						"default":     false,
					},
					"family": map[string]any{
						"type":        "string",
						"description": "Optional filter by family or group (e.g. 'C-Tunnel Originals', 'Gaming', 'Reverse-L4', 'L3-Direct').",
					},
					"mode": map[string]any{
						"type":        "string",
						"description": "Filter by mode availability.",
						"enum":        []string{"all", "direct", "reverse"},
						"default":     "all",
					},
				}),
			},
			handler: func(_ context.Context, _ *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					IncludeLegacy bool   `json:"include_legacy"`
					Family        string `json:"family"`
					Mode          string `json:"mode"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if args.Mode != "" && args.Mode != "all" && args.Mode != "direct" && args.Mode != "reverse" {
					return errorResult("mode must be all, direct, or reverse")
				}
				list := buildProtocolCatalog(args.IncludeLegacy, args.Family, args.Mode)
				return textResult(map[string]any{
					"count":     len(list),
					"protocols": list,
				})
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_list_tunnels",
				Description: "List all configured C-Tunnel tunnels with redacted secrets and live runtime status.",
				InputSchema: objectSchema(map[string]any{
					"role": map[string]any{
						"type":        "string",
						"description": "Optional role filter.",
						"enum":        []string{"iran", "kharej"},
					},
					"method": map[string]any{
						"type":        "string",
						"description": "Optional method filter (e.g. atlas, xgre, wssmux).",
					},
				}),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Role   string `json:"role"`
					Method string `json:"method"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if args.Role != "" && args.Role != "iran" && args.Role != "kharej" {
					return errorResult("role must be iran or kharej")
				}
				st, err := s.backend.LoadStoreReadOnly()
				if err != nil {
					return errorResult(err.Error())
				}
				var filtered []catalog.TunnelConfig
				for _, tc := range st.Tunnels {
					if args.Role != "" && tc.Role != args.Role {
						continue
					}
					if args.Method != "" && !strings.EqualFold(tc.Method, strings.TrimSpace(args.Method)) {
						continue
					}
					filtered = append(filtered, tc)
				}
				runtimes := s.backend.GetTunnelRuntime(filtered, false)
				type item struct {
					Config RedactedTunnel `json:"config"`
					Status TunnelRuntime  `json:"status"`
				}
				items := make([]item, len(filtered))
				for i, tc := range filtered {
					items[i] = item{
						Config: RedactTunnel(tc, false),
						Status: runtimes[i],
					}
				}
				return textResult(map[string]any{
					"count":   len(items),
					"tunnels": items,
				})
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_get_tunnel",
				Description: "Inspect one tunnel's redacted configuration, live status, ping, active lanes, systemd state, quota, and effective GOMEMLIMIT.",
				InputSchema: objectSchema(map[string]any{
					"name": map[string]any{
						"type":        "string",
						"description": "Tunnel name.",
					},
					"include_ping": map[string]any{
						"type":        "boolean",
						"description": "Measure live RTT/jitter when tunnel is active (default true).",
						"default":     true,
					},
				}, "name"),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Name        string `json:"name"`
					IncludePing *bool  `json:"include_ping"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if err := ValidateTunnelName(args.Name); err != nil {
					return errorResult(err.Error())
				}
				st, err := s.backend.LoadStoreReadOnly()
				if err != nil {
					return errorResult(err.Error())
				}
				tc, ok := st.Find(args.Name)
				if !ok {
					return errorResult(fmt.Sprintf("tunnel %q not found", args.Name))
				}
				ping := true
				if args.IncludePing != nil {
					ping = *args.IncludePing
				}
				rts := s.backend.GetTunnelRuntime([]catalog.TunnelConfig{tc}, ping)
				return textResult(map[string]any{
					"config": RedactTunnel(tc, false),
					"status": rts[0],
				})
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_create_tunnel",
				Description: "Create a new C-Tunnel tunnel (supports active Reverse/Direct methods including atlas, helios, faketcp, xgre, ws/wsmux/wss/wssmux, quic-datagram, and gaming). Pass dry_run=true to validate and preview without writing.",
				InputSchema: objectSchema(map[string]any{
					"name":                map[string]any{"type": "string", "description": "Optional tunnel name (1-10 chars, [a-z0-9-])."},
					"role":                map[string]any{"type": "string", "enum": []string{"iran", "kharej"}, "description": "Server role."},
					"method":              map[string]any{"type": "string", "description": "Transport method name (e.g. atlas, helios, faketcp, xgre, wssmux, quic-datagram, game-udp)."},
					"local_ip":            map[string]any{"type": "string", "description": "Local underlay IPv4/IPv6 address."},
					"remote_ip":           map[string]any{"type": "string", "description": "Peer underlay IPv4/IPv6 address (optional for passive listeners)."},
					"local_alternates":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional alternate local IPs for multipath."},
					"remote_alternates":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional alternate remote IPs for multipath."},
					"port":                map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
					"mtu":                 map[string]any{"type": "integer", "minimum": 576, "maximum": 9000},
					"profile":             map[string]any{"type": "string", "enum": []string{"auto", "eco", "turbo", "hyper"}},
					"reverse":             map[string]any{"type": "boolean"},
					"no_interface":        map[string]any{"type": "boolean"},
					"ports":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Forwarded ports on iran side (e.g. ['443', '2053=8443'])."},
					"lanes":               map[string]any{"type": "integer", "minimum": 1, "maximum": 16},
					"sni":                 map[string]any{"type": "string"},
					"token":               map[string]any{"type": "string", "description": "Optional shared passphrase (8+ chars) or 64-hex token."},
					"stream_tls":          map[string]any{"type": "boolean"},
					"stream_pin":          map[string]any{"type": "string", "description": "64-hex SHA-256 listener certificate fingerprint."},
					"stream_padding":      map[string]any{"type": "integer", "minimum": 0},
					"stream_jitter_ms":    map[string]any{"type": "integer", "minimum": 0},
					"stream_edge":         map[string]any{"type": "string"},
					"quic_obfuscate":      map[string]any{"type": "boolean"},
					"quic_congestion":     map[string]any{"type": "string", "enum": []string{"reno", "bbr"}},
					"fec_mode":            map[string]any{"type": "string", "enum": []string{"fixed", "adaptive"}},
					"send_real_client_ip": map[string]any{"type": "boolean"},
					"faketcp_handshake":   map[string]any{"type": "boolean"},
					"faketcp_rst_guard":   map[string]any{"type": "boolean"},
					"backup_method":       map[string]any{"type": "string"},
					"backup_port":         map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
					"quota_gb":            map[string]any{"type": "number", "minimum": 0},
					"rate_mbps":           map[string]any{"type": "integer", "minimum": 0},
					"padding":             map[string]any{"type": "integer", "minimum": 0, "maximum": 64},
					"start":               map[string]any{"type": "boolean", "default": true, "description": "Start and enable tunnel immediately when dry_run=false."},
					"dry_run":             map[string]any{"type": "boolean", "default": false, "description": "Validate and return plan without writing state or starting services."},
				}, "role", "method", "local_ip"),
			},
			mutating: true,
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Name             string   `json:"name"`
					Role             string   `json:"role"`
					Method           string   `json:"method"`
					LocalIP          string   `json:"local_ip"`
					RemoteIP         string   `json:"remote_ip"`
					LocalAlternates  []string `json:"local_alternates"`
					RemoteAlternates []string `json:"remote_alternates"`
					Port             int      `json:"port"`
					MTU              int      `json:"mtu"`
					Profile          string   `json:"profile"`
					Reverse          bool     `json:"reverse"`
					NoInterface      bool     `json:"no_interface"`
					Ports            []string `json:"ports"`
					Lanes            int      `json:"lanes"`
					SNI              string   `json:"sni"`
					Token            string   `json:"token"`
					StreamTLS        bool     `json:"stream_tls"`
					StreamPin        string   `json:"stream_pin"`
					StreamPadding    int      `json:"stream_padding"`
					StreamJitterMS   int      `json:"stream_jitter_ms"`
					StreamEdge       string   `json:"stream_edge"`
					QUICObfuscate    bool     `json:"quic_obfuscate"`
					QUICCongestion   string   `json:"quic_congestion"`
					FECMode          string   `json:"fec_mode"`
					SendRealClientIP bool     `json:"send_real_client_ip"`
					FakeTCPHandshake bool     `json:"faketcp_handshake"`
					FakeTCPRSTGuard  *bool    `json:"faketcp_rst_guard"`
					BackupMethod     string   `json:"backup_method"`
					BackupPort       int      `json:"backup_port"`
					QuotaGB          float64  `json:"quota_gb"`
					RateMbps         int      `json:"rate_mbps"`
					Padding          int      `json:"padding"`
					Start            *bool    `json:"start"`
					DryRun           bool     `json:"dry_run"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if args.Name != "" {
					if err := ValidateTunnelName(args.Name); err != nil {
						return errorResult(err.Error())
					}
				}
				if err := ValidateIPOrHost(args.LocalIP); err != nil {
					return errorResult(err.Error())
				}
				if args.RemoteIP != "" {
					if err := ValidateIPOrHost(args.RemoteIP); err != nil {
						return errorResult(err.Error())
					}
				}
				if args.Port != 0 {
					if err := ValidatePort(args.Port); err != nil {
						return errorResult(err.Error())
					}
				}
				tc := catalog.TunnelConfig{
					Name:             args.Name,
					Role:             args.Role,
					Method:           args.Method,
					LocalIP:          args.LocalIP,
					RemoteIP:         args.RemoteIP,
					LocalAlternates:  args.LocalAlternates,
					RemoteAlternates: args.RemoteAlternates,
					Port:             args.Port,
					MTU:              args.MTU,
					Profile:          args.Profile,
					Reverse:          args.Reverse,
					NoInterface:      args.NoInterface,
					Ports:            args.Ports,
					Lanes:            args.Lanes,
					SNI:              args.SNI,
					Token:            args.Token,
					StreamTLS:        args.StreamTLS,
					StreamPin:        args.StreamPin,
					StreamPadding:    args.StreamPadding,
					StreamJitterMS:   args.StreamJitterMS,
					StreamEdge:       args.StreamEdge,
					QUICObfuscate:    args.QUICObfuscate,
					QUICCongestion:   args.QUICCongestion,
					FECMode:          args.FECMode,
					SendRealClientIP: args.SendRealClientIP,
					FakeTCPHandshake: args.FakeTCPHandshake,
					FakeTCPRSTGuard:  args.FakeTCPRSTGuard,
					BackupMethod:     args.BackupMethod,
					BackupPort:       args.BackupPort,
					QuotaGB:          args.QuotaGB,
					RateMbps:         args.RateMbps,
					Padding:          args.Padding,
				}
				start := true
				if args.Start != nil {
					start = *args.Start
				}
				res, err := s.backend.CreateTunnel(tc, start, args.DryRun)
				if err != nil {
					return errorResult(RedactText(err.Error(), args.Token))
				}
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_update_tunnel",
				Description: "Modify an existing tunnel's ports, profile, lanes, TLS/SNI, or transport options with optional safe reload. Pass dry_run=true to preview changes without saving.",
				InputSchema: objectSchema(map[string]any{
					"name":                map[string]any{"type": "string", "description": "Existing tunnel name."},
					"local_ip":            map[string]any{"type": "string"},
					"remote_ip":           map[string]any{"type": "string"},
					"port":                map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
					"mtu":                 map[string]any{"type": "integer", "minimum": 576, "maximum": 9000},
					"profile":             map[string]any{"type": "string", "enum": []string{"auto", "eco", "turbo", "hyper"}},
					"ports":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"lanes":               map[string]any{"type": "integer", "minimum": 1, "maximum": 16},
					"sni":                 map[string]any{"type": "string"},
					"token":               map[string]any{"type": "string"},
					"stream_tls":          map[string]any{"type": "boolean"},
					"stream_pin":          map[string]any{"type": "string"},
					"stream_padding":      map[string]any{"type": "integer", "minimum": 0},
					"stream_jitter_ms":    map[string]any{"type": "integer", "minimum": 0},
					"stream_edge":         map[string]any{"type": "string"},
					"quic_obfuscate":      map[string]any{"type": "boolean"},
					"quic_congestion":     map[string]any{"type": "string", "enum": []string{"reno", "bbr"}},
					"fec_mode":            map[string]any{"type": "string", "enum": []string{"fixed", "adaptive"}},
					"send_real_client_ip": map[string]any{"type": "boolean"},
					"faketcp_handshake":   map[string]any{"type": "boolean"},
					"faketcp_rst_guard":   map[string]any{"type": "boolean"},
					"backup_method":       map[string]any{"type": "string"},
					"backup_port":         map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
					"quota_gb":            map[string]any{"type": "number", "minimum": 0},
					"rate_mbps":           map[string]any{"type": "integer", "minimum": 0},
					"padding":             map[string]any{"type": "integer", "minimum": 0, "maximum": 64},
					"restart":             map[string]any{"type": "boolean", "default": true},
					"dry_run":             map[string]any{"type": "boolean", "default": false},
				}, "name"),
			},
			mutating: true,
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				if len(bytes.TrimSpace(raw)) == 0 {
					raw = json.RawMessage(`{}`)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(raw, &fields); err != nil {
					return errorResult("invalid arguments: " + err.Error())
				}
				var args struct {
					Name             string   `json:"name"`
					LocalIP          *string  `json:"local_ip"`
					RemoteIP         *string  `json:"remote_ip"`
					Port             *int     `json:"port"`
					MTU              *int     `json:"mtu"`
					Profile          *string  `json:"profile"`
					Ports            []string `json:"ports"`
					Lanes            *int     `json:"lanes"`
					SNI              *string  `json:"sni"`
					Token            *string  `json:"token"`
					StreamTLS        *bool    `json:"stream_tls"`
					StreamPin        *string  `json:"stream_pin"`
					StreamPadding    *int     `json:"stream_padding"`
					StreamJitterMS   *int     `json:"stream_jitter_ms"`
					StreamEdge       *string  `json:"stream_edge"`
					QUICObfuscate    *bool    `json:"quic_obfuscate"`
					QUICCongestion   *string  `json:"quic_congestion"`
					FECMode          *string  `json:"fec_mode"`
					SendRealClientIP *bool    `json:"send_real_client_ip"`
					FakeTCPHandshake *bool    `json:"faketcp_handshake"`
					FakeTCPRSTGuard  *bool    `json:"faketcp_rst_guard"`
					BackupMethod     *string  `json:"backup_method"`
					BackupPort       *int     `json:"backup_port"`
					QuotaGB          *float64 `json:"quota_gb"`
					RateMbps         *int     `json:"rate_mbps"`
					Padding          *int     `json:"padding"`
					Restart          *bool    `json:"restart"`
					DryRun           bool     `json:"dry_run"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if err := ValidateTunnelName(args.Name); err != nil {
					return errorResult(err.Error())
				}
				if args.LocalIP != nil {
					if err := ValidateIPOrHost(*args.LocalIP); err != nil {
						return errorResult(err.Error())
					}
				}
				if args.RemoteIP != nil && *args.RemoteIP != "" {
					if err := ValidateIPOrHost(*args.RemoteIP); err != nil {
						return errorResult(err.Error())
					}
				}
				if args.Port != nil {
					if err := ValidatePort(*args.Port); err != nil {
						return errorResult(err.Error())
					}
				}
				_, hasPorts := fields["ports"]
				restart := true
				if args.Restart != nil {
					restart = *args.Restart
				}
				patch := TunnelPatch{
					LocalIP:          args.LocalIP,
					RemoteIP:         args.RemoteIP,
					Port:             args.Port,
					MTU:              args.MTU,
					Profile:          args.Profile,
					Ports:            args.Ports,
					HasPorts:         hasPorts,
					Lanes:            args.Lanes,
					SNI:              args.SNI,
					Token:            args.Token,
					StreamTLS:        args.StreamTLS,
					StreamPin:        args.StreamPin,
					StreamPadding:    args.StreamPadding,
					StreamJitterMS:   args.StreamJitterMS,
					StreamEdge:       args.StreamEdge,
					QUICObfuscate:    args.QUICObfuscate,
					QUICCongestion:   args.QUICCongestion,
					FECMode:          args.FECMode,
					SendRealClientIP: args.SendRealClientIP,
					FakeTCPHandshake: args.FakeTCPHandshake,
					FakeTCPRSTGuard:  args.FakeTCPRSTGuard,
					BackupMethod:     args.BackupMethod,
					BackupPort:       args.BackupPort,
					QuotaGB:          args.QuotaGB,
					RateMbps:         args.RateMbps,
					Padding:          args.Padding,
					Restart:          restart,
				}
				res, err := s.backend.UpdateTunnel(args.Name, patch, args.DryRun)
				if err != nil {
					tok := ""
					if args.Token != nil {
						tok = *args.Token
					}
					return errorResult(RedactText(err.Error(), tok))
				}
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_tunnel_action",
				Description: "Run a lifecycle action on a tunnel service: start, stop, restart, enable, or disable.",
				InputSchema: objectSchema(map[string]any{
					"name":   map[string]any{"type": "string", "description": "Tunnel name."},
					"action": map[string]any{"type": "string", "enum": []string{"start", "stop", "restart", "enable", "disable"}},
				}, "name", "action"),
			},
			mutating: true,
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Name   string `json:"name"`
					Action string `json:"action"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if err := ValidateTunnelName(args.Name); err != nil {
					return errorResult(err.Error())
				}
				res, err := s.backend.TunnelAction(args.Name, args.Action)
				if err != nil {
					return errorResult(err.Error())
				}
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_delete_tunnel",
				Description: "Permanently stop, tear down, and delete a tunnel. Requires confirm=true as an explicit safety guard.",
				InputSchema: objectSchema(map[string]any{
					"name":    map[string]any{"type": "string", "description": "Tunnel name to delete."},
					"confirm": map[string]any{"type": "boolean", "description": "Must be explicitly set to true to proceed with deletion."},
				}, "name", "confirm"),
			},
			mutating: true,
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Name    string `json:"name"`
					Confirm bool   `json:"confirm"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if err := ValidateTunnelName(args.Name); err != nil {
					return errorResult(err.Error())
				}
				if !args.Confirm {
					return errorResult(fmt.Sprintf("deletion refused: set confirm=true to delete tunnel %q", args.Name))
				}
				if err := s.backend.DeleteTunnel(args.Name); err != nil {
					return errorResult(err.Error())
				}
				return textResult(map[string]any{
					"deleted": true,
					"name":    args.Name,
				})
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_setup_link_generate",
				Description: "Generate a compact ctunnel://v1_ peer setup link for an existing tunnel (note: setup links carry the shared tunnel secret for peer pairing).",
				InputSchema: objectSchema(map[string]any{
					"name":                    map[string]any{"type": "string", "description": "Tunnel name."},
					"include_install_command": map[string]any{"type": "boolean", "default": false},
					"include_mikrotik":        map[string]any{"type": "boolean", "default": false},
				}, "name"),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Name                  string `json:"name"`
					IncludeInstallCommand bool   `json:"include_install_command"`
					IncludeMikroTik       bool   `json:"include_mikrotik"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if err := ValidateTunnelName(args.Name); err != nil {
					return errorResult(err.Error())
				}
				st, err := s.backend.LoadStoreReadOnly()
				if err != nil {
					return errorResult(err.Error())
				}
				tc, ok := st.Find(args.Name)
				if !ok {
					return errorResult(fmt.Sprintf("tunnel %q not found", args.Name))
				}
				link, err := catalog.EncodeSetupLink(tc)
				if err != nil {
					return errorResult(err.Error())
				}
				out := map[string]any{
					"name":    tc.Name,
					"method":  tc.Method,
					"link":    link,
					"warning": "setup link contains the shared tunnel secret; share only over a trusted channel",
				}
				if args.IncludeInstallCommand {
					if cmd := catalog.OneLineInstallCommand(link); cmd != "" {
						out["install_command"] = cmd
					}
				}
				if args.IncludeMikroTik {
					if mk := tunnel.MikroTik(tc); mk != "" {
						out["mikrotik"] = mk
					}
				}
				return textResult(out)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_setup_link_parse",
				Description: "Decode and inspect a compact ctunnel://v1_ setup link. Secret token is redacted by default unless include_secret=true.",
				InputSchema: objectSchema(map[string]any{
					"link":           map[string]any{"type": "string", "description": "Setup link starting with ctunnel://"},
					"include_secret": map[string]any{"type": "boolean", "default": false},
				}, "link"),
			},
			handler: func(_ context.Context, _ *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Link          string `json:"link"`
					IncludeSecret bool   `json:"include_secret"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				tc, err := catalog.DecodeSetupLink(args.Link)
				if err != nil {
					return errorResult(err.Error())
				}
				return textResult(map[string]any{
					"config":          RedactTunnel(tc, args.IncludeSecret),
					"secret_redacted": !args.IncludeSecret,
				})
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_connection_test",
				Description: "Run C-Tunnel's real end-to-end transport verification engine (TLS pin, framing handshake, mutual auth, and optional payload echo/speed verification).",
				InputSchema: objectSchema(map[string]any{
					"method":        map[string]any{"type": "string"},
					"host":          map[string]any{"type": "string"},
					"port":          map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
					"token":         map[string]any{"type": "string", "minLength": 16},
					"sni":           map[string]any{"type": "string"},
					"stream_tls":    map[string]any{"type": "boolean"},
					"stream_pin":    map[string]any{"type": "string"},
					"stream_edge":   map[string]any{"type": "string"},
					"padding":       map[string]any{"type": "integer", "minimum": 0, "maximum": 64},
					"timeout_ms":    map[string]any{"type": "integer", "minimum": 1000, "maximum": 30000},
					"echo_count":    map[string]any{"type": "integer", "minimum": 1, "maximum": 20},
					"echo_bytes":    map[string]any{"type": "integer", "minimum": 32, "maximum": 4096},
					"echo_addr":     map[string]any{"type": "string", "description": "Optional forwarded host:port for end-to-end TCP echo verification."},
					"echo_udp_addr": map[string]any{"type": "string", "description": "Optional forwarded host:port for UDP datagram echo verification."},
					"measure_speed": map[string]any{"type": "boolean"},
					"direct":        map[string]any{"type": "boolean"},
				}, "method", "host", "port", "token"),
			},
			handler: func(ctx context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Method       string `json:"method"`
					Host         string `json:"host"`
					Port         int    `json:"port"`
					Token        string `json:"token"`
					SNI          string `json:"sni"`
					StreamTLS    bool   `json:"stream_tls"`
					StreamPin    string `json:"stream_pin"`
					StreamEdge   string `json:"stream_edge"`
					Padding      int    `json:"padding"`
					TimeoutMS    int    `json:"timeout_ms"`
					EchoCount    int    `json:"echo_count"`
					EchoBytes    int    `json:"echo_bytes"`
					EchoAddr     string `json:"echo_addr"`
					EchoUDPAddr  string `json:"echo_udp_addr"`
					MeasureSpeed bool   `json:"measure_speed"`
					Direct       bool   `json:"direct"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if err := ValidateIPOrHost(args.Host); err != nil {
					return errorResult(err.Error())
				}
				if err := ValidatePort(args.Port); err != nil {
					return errorResult(err.Error())
				}
				if len(args.Token) < 16 {
					return errorResult("token must be at least 16 characters")
				}
				if args.EchoAddr != "" {
					if err := ValidateHostPort(args.EchoAddr); err != nil {
						return errorResult(err.Error())
					}
				}
				if args.EchoUDPAddr != "" {
					if err := ValidateHostPort(args.EchoUDPAddr); err != nil {
						return errorResult(err.Error())
					}
				}
				spec := conntest.VerifySpec{
					Method:       args.Method,
					Host:         args.Host,
					Port:         args.Port,
					Token:        args.Token,
					SNI:          args.SNI,
					StreamTLS:    args.StreamTLS,
					StreamPin:    args.StreamPin,
					StreamEdge:   args.StreamEdge,
					Padding:      args.Padding,
					EchoCount:    args.EchoCount,
					EchoBytes:    args.EchoBytes,
					EchoAddr:     args.EchoAddr,
					EchoUDPAddr:  args.EchoUDPAddr,
					MeasureSpeed: args.MeasureSpeed,
					Direct:       args.Direct,
				}
				if args.TimeoutMS > 0 {
					if args.TimeoutMS < 1000 || args.TimeoutMS > 30000 {
						return errorResult("timeout_ms must be between 1000 and 30000")
					}
					spec.Timeout = time.Duration(args.TimeoutMS) * time.Millisecond
				}
				res := s.backend.ConnectionTest(ctx, spec)
				res.Reason = RedactText(res.Reason, args.Token)
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_kernel_routes",
				Description: "Inspect active C-Tunnel kernel interfaces (ct-*), GRE/multipath routes, proto static vs legacy proto 77 status, and interface link health.",
				InputSchema: objectSchema(map[string]any{
					"name": map[string]any{
						"type":        "string",
						"description": "Optional tunnel name filter.",
					},
				}),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Name string `json:"name"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if args.Name != "" {
					if err := ValidateTunnelName(args.Name); err != nil {
						return errorResult(err.Error())
					}
				}
				res, err := s.backend.KernelRoutes(args.Name)
				if err != nil {
					return errorResult(err.Error())
				}
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_service_logs",
				Description: "Fetch bounded recent journald logs (max 200 lines) for an allowlisted C-Tunnel unit (panel, agent, proxy, or tunnel name) with automatic secret redaction.",
				InputSchema: objectSchema(map[string]any{
					"unit":  map[string]any{"type": "string", "description": "Service alias ('panel', 'agent', 'proxy') or validated tunnel name/unit."},
					"lines": map[string]any{"type": "integer", "minimum": 1, "maximum": maxLogLines, "default": defaultLogLines},
				}, "unit"),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Unit  string `json:"unit"`
					Lines *int   `json:"lines"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				lines := defaultLogLines
				if args.Lines != nil {
					if *args.Lines < 1 || *args.Lines > maxLogLines {
						return errorResult(fmt.Sprintf("lines must be between 1 and %d", maxLogLines))
					}
					lines = *args.Lines
				}
				res, err := s.backend.ServiceLogs(args.Unit, lines)
				if err != nil {
					return errorResult(err.Error())
				}
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_panel_manage",
				Description: "Inspect or manage the C-Tunnel Web Panel: status, configure, start, stop, restart, or temp_link (30-minute expiring login link).",
				InputSchema: objectSchema(map[string]any{
					"action":          map[string]any{"type": "string", "enum": []string{"status", "configure", "start", "stop", "restart", "temp_link"}},
					"port":            map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
					"base_path":       map[string]any{"type": "string"},
					"domain":          map[string]any{"type": "string"},
					"allowed_ips":     map[string]any{"type": "string"},
					"session_minutes": map[string]any{"type": "integer", "minimum": 0, "maximum": 43200},
					"theme":           map[string]any{"type": "string"},
					"lang":            map[string]any{"type": "string"},
					"ttl_minutes":     map[string]any{"type": "integer", "minimum": 1, "maximum": 30, "default": 30},
				}, "action"),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					Action         string  `json:"action"`
					Port           *int    `json:"port"`
					BasePath       *string `json:"base_path"`
					Domain         *string `json:"domain"`
					AllowedIPs     *string `json:"allowed_ips"`
					SessionMinutes *int    `json:"session_minutes"`
					Theme          *string `json:"theme"`
					Lang           *string `json:"lang"`
					TTLMinutes     *int    `json:"ttl_minutes"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if args.Action != "status" && s.readOnly {
					return errorResult("server is running in read-only mode; panel action " + args.Action + " is disabled")
				}
				switch args.Action {
				case "status":
					res, err := s.backend.PanelStatus()
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(res)
				case "configure":
					res, err := s.backend.PanelConfigure(PanelConfigPatch{
						Port:           args.Port,
						BasePath:       args.BasePath,
						Domain:         args.Domain,
						AllowedIPs:     args.AllowedIPs,
						SessionMinutes: args.SessionMinutes,
						Theme:          args.Theme,
						Lang:           args.Lang,
					})
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(res)
				case "start", "stop", "restart":
					state, err := s.backend.PanelServiceAction(args.Action)
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(map[string]any{"action": args.Action, "service": state})
				case "temp_link":
					ttl := notify.DefaultPanelTokenTTL
					if args.TTLMinutes != nil {
						if *args.TTLMinutes < 1 || *args.TTLMinutes > 30 {
							return errorResult("ttl_minutes must be between 1 and 30")
						}
						ttl = time.Duration(*args.TTLMinutes) * time.Minute
					}
					res, err := s.backend.PanelTempLink(ttl)
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(res)
				default:
					return errorResult("unsupported panel action: " + args.Action)
				}
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_telegram_bot",
				Description: "Inspect, configure (secret-redacted), restart, or health-check the C-Tunnel Telegram bot.",
				InputSchema: objectSchema(map[string]any{
					"action":            map[string]any{"type": "string", "enum": []string{"status", "configure", "restart", "health_check"}},
					"token":             map[string]any{"type": "string"},
					"chat_id":           map[string]any{"type": "string"},
					"admins":            map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
					"mini_app_url":      map[string]any{"type": "string"},
					"auto_backup_hours": map[string]any{"type": "integer", "minimum": 0, "maximum": 720},
					"down":              map[string]any{"type": "boolean"},
					"failover":          map[string]any{"type": "boolean"},
					"restart":           map[string]any{"type": "boolean"},
					"daily":             map[string]any{"type": "boolean"},
					"daily_at":          map[string]any{"type": "string"},
					"lang":              map[string]any{"type": "string", "enum": []string{"auto", "fa", "en"}},
					"remove":            map[string]any{"type": "boolean"},
					"send_test":         map[string]any{"type": "boolean", "default": false, "description": "Only for health_check: send a test message to configured admins."},
				}, "action"),
			},
			handler: func(ctx context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				if len(bytes.TrimSpace(raw)) == 0 {
					raw = json.RawMessage(`{}`)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(raw, &fields); err != nil {
					return errorResult("invalid arguments: " + err.Error())
				}
				var args struct {
					Action          string  `json:"action"`
					Token           *string `json:"token"`
					ChatID          *string `json:"chat_id"`
					Admins          []int64 `json:"admins"`
					MiniAppURL      *string `json:"mini_app_url"`
					AutoBackupHours *int    `json:"auto_backup_hours"`
					Down            *bool   `json:"down"`
					Failover        *bool   `json:"failover"`
					Restart         *bool   `json:"restart"`
					Daily           *bool   `json:"daily"`
					DailyAt         *string `json:"daily_at"`
					Lang            *string `json:"lang"`
					Remove          bool    `json:"remove"`
					SendTest        bool    `json:"send_test"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if (args.Action == "configure" || args.Action == "restart" || (args.Action == "health_check" && args.SendTest)) && s.readOnly {
					return errorResult("server is running in read-only mode; telegram action " + args.Action + " is disabled")
				}
				switch args.Action {
				case "status":
					res, err := s.backend.TelegramStatus()
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(res)
				case "configure":
					_, hasAdmins := fields["admins"]
					res, err := s.backend.TelegramConfigure(TelegramConfigPatch{
						Token:           args.Token,
						ChatID:          args.ChatID,
						Admins:          args.Admins,
						HasAdmins:       hasAdmins,
						MiniAppURL:      args.MiniAppURL,
						AutoBackupHours: args.AutoBackupHours,
						Down:            args.Down,
						Failover:        args.Failover,
						Restart:         args.Restart,
						Daily:           args.Daily,
						DailyAt:         args.DailyAt,
						Lang:            args.Lang,
						Remove:          args.Remove,
					})
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(res)
				case "restart":
					state, err := s.backend.TelegramRestart()
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(map[string]any{"action": "restart", "agent_service": state})
				case "health_check":
					res, err := s.backend.TelegramHealthCheck(ctx, args.SendTest)
					if err != nil {
						return errorResult(err.Error())
					}
					return textResult(res)
				default:
					return errorResult("unsupported telegram action: " + args.Action)
				}
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_backup_export",
				Description: "Create or inspect a redacted summary of a C-Tunnel backup archive. Optionally write the full backup JSON to output_path (mode 0600, blocked in read-only mode).",
				InputSchema: objectSchema(map[string]any{
					"output_path": map[string]any{"type": "string", "description": "Optional safe path to write the full backup archive (mode 0600)."},
				}),
			},
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					OutputPath string `json:"output_path"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if args.OutputPath != "" {
					if s.readOnly {
						return errorResult("server is running in read-only mode; writing backup files is disabled")
					}
					if err := ValidateSafePath(args.OutputPath); err != nil {
						return errorResult(err.Error())
					}
				}
				res, err := s.backend.ExportBackup(args.OutputPath, !s.readOnly)
				if err != nil {
					return errorResult(err.Error())
				}
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_backup_restore",
				Description: "Validate or restore a C-Tunnel backup archive across servers. Defaults to dry_run=true; applying changes requires dry_run=false AND confirm=true.",
				InputSchema: objectSchema(map[string]any{
					"input_path":  map[string]any{"type": "string", "description": "Safe path to a ctunnel-backup JSON file."},
					"backup_json": map[string]any{"type": "string", "description": "Inline ctunnel-backup JSON payload (alternative to input_path)."},
					"overwrite":   map[string]any{"type": "boolean", "default": false},
					"dry_run":     map[string]any{"type": "boolean", "default": true},
					"confirm":     map[string]any{"type": "boolean", "default": false, "description": "Must be true when dry_run=false."},
				}),
			},
			mutating: true,
			handler: func(_ context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct {
					InputPath  string `json:"input_path"`
					BackupJSON string `json:"backup_json"`
					Overwrite  bool   `json:"overwrite"`
					DryRun     *bool  `json:"dry_run"`
					Confirm    bool   `json:"confirm"`
				}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				if (args.InputPath == "") == (args.BackupJSON == "") {
					return errorResult("provide exactly one of input_path or backup_json")
				}
				dryRun := true
				if args.DryRun != nil {
					dryRun = *args.DryRun
				}
				if !dryRun && !args.Confirm {
					return errorResult("restore refused: set confirm=true when dry_run=false")
				}
				var data []byte
				if args.InputPath != "" {
					if err := ValidateSafePath(args.InputPath); err != nil {
						return errorResult(err.Error())
					}
					f, err := os.Open(args.InputPath)
					if err != nil {
						return errorResult(err.Error())
					}
					defer f.Close()
					data, err = io.ReadAll(io.LimitReader(f, tunnel.MaxBackupBytes+1))
					if err != nil {
						return errorResult(err.Error())
					}
				} else {
					data = []byte(args.BackupJSON)
				}
				if len(data) > tunnel.MaxBackupBytes {
					return errorResult("backup payload exceeds maximum allowed size")
				}
				res, err := s.backend.RestoreBackup(data, args.Overwrite, dryRun)
				if err != nil {
					return errorResult(RedactText(err.Error()))
				}
				return textResult(res)
			},
		},
		{
			tool: Tool{
				Name:        "ctunnel_check_update",
				Description: "Perform a safe, non-destructive check for newer C-Tunnel releases against the configured GitHub repository.",
				InputSchema: objectSchema(nil),
			},
			handler: func(ctx context.Context, s *Server, raw json.RawMessage) ToolCallResult {
				var args struct{}
				if err := decodeStrictArgs(raw, &args); err != nil {
					return errorResult(err.Error())
				}
				res, err := s.backend.CheckUpdate(ctx)
				if err != nil {
					return errorResult(err.Error())
				}
				return textResult(res)
			},
		},
	}
}
