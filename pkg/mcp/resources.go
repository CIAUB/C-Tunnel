package mcp

import (
	"encoding/json"
	"fmt"
)

func defaultResources() []Resource {
	return []Resource{
		{
			URI:         "ctunnel://status",
			Name:        "System Status",
			Description: "Current C-Tunnel version, host resources, systemd services, and tunnel counts.",
			MimeType:    "application/json",
		},
		{
			URI:         "ctunnel://tunnels",
			Name:        "Configured Tunnels",
			Description: "All configured tunnels with redacted secrets and live status.",
			MimeType:    "application/json",
		},
		{
			URI:         "ctunnel://protocols",
			Name:        "Protocol Catalog",
			Description: "Active C-Tunnel protocols, capabilities, and required parameters.",
			MimeType:    "application/json",
		},
		{
			URI:         "ctunnel://traffic/summary",
			Name:        "Traffic Summary",
			Description: "Cumulative RX/TX totals, per-tunnel live rates, and 15m traffic history.",
			MimeType:    "application/json",
		},
	}
}

func (s *Server) readResource(uri string) ([]ResourceContent, error) {
	var payload any
	switch uri {
	case "ctunnel://status":
		info, err := s.backend.SystemInfo()
		if err != nil {
			return nil, err
		}
		info.ReadOnly = s.readOnly
		payload = info
	case "ctunnel://tunnels":
		st, err := s.backend.LoadStoreReadOnly()
		if err != nil {
			return nil, err
		}
		runtimes := s.backend.GetTunnelRuntime(st.Tunnels, false)
		type entry struct {
			Config RedactedTunnel `json:"config"`
			Status TunnelRuntime  `json:"status"`
		}
		items := make([]entry, len(st.Tunnels))
		for i, tc := range st.Tunnels {
			items[i] = entry{
				Config: RedactTunnel(tc, false),
				Status: runtimes[i],
			}
		}
		payload = map[string]any{
			"count":   len(items),
			"tunnels": items,
		}
	case "ctunnel://protocols":
		list := buildProtocolCatalog(false, "", "all")
		payload = map[string]any{
			"count":     len(list),
			"protocols": list,
		}
	case "ctunnel://traffic/summary":
		stats, err := s.backend.TrafficStats("15m")
		if err != nil {
			return nil, err
		}
		payload = stats
	default:
		return nil, fmt.Errorf("unknown resource URI %q", uri)
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	return []ResourceContent{
		{
			URI:      uri,
			MimeType: "application/json",
			Text:     string(b),
		},
	}, nil
}
