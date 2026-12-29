package mcp

import "fmt"

func defaultPrompts() []Prompt {
	return []Prompt{
		{
			Name:        "diagnose_tunnel",
			Description: "Inspect health, routes, ping, logs, and failure causes for a named C-Tunnel tunnel.",
			Arguments: []PromptArgument{
				{
					Name:        "name",
					Description: "Tunnel name to diagnose.",
					Required:    true,
				},
			},
		},
		{
			Name:        "setup_reverse_tunnel",
			Description: "Guide creating a reverse C-Tunnel link between an Iran server and a Kharej server.",
			Arguments: []PromptArgument{
				{Name: "method", Description: "Protocol method (e.g. atlas, helios, wssmux, xgre, faketcp).", Required: true},
				{Name: "iran_ip", Description: "Public IP of the Iran server.", Required: true},
				{Name: "kharej_ip", Description: "Public IP of the Kharej server.", Required: true},
			},
		},
		{
			Name:        "audit_server_resources",
			Description: "Audit server CPU, RAM, swap, disk, GOMEMLIMIT targets, traffic, and service health.",
		},
	}
}

func (s *Server) getPrompt(name string, args map[string]string) (string, []PromptMessage, error) {
	switch name {
	case "diagnose_tunnel":
		tunName := args["name"]
		if err := ValidateTunnelName(tunName); err != nil {
			return "", nil, err
		}
		text := fmt.Sprintf(
			"Diagnose C-Tunnel tunnel %q systematically:\n"+
				"1. Call ctunnel_get_tunnel(name=%q, include_ping=true) to inspect redacted config, systemd state, ping, lanes, and GOMEMLIMIT.\n"+
				"2. Call ctunnel_kernel_routes(name=%q) to check interface state and verify routes use proto static rather than legacy proto 77.\n"+
				"3. Call ctunnel_service_logs(unit=%q, lines=80) to review recent errors (tokens are redacted automatically).\n"+
				"4. Summarize root cause, whether the issue is local/firewall/peer/auth/MTU, and propose the minimal fix.",
			tunName, tunName, tunName, tunName,
		)
		return "Diagnose a C-Tunnel tunnel", []PromptMessage{
			{Role: "user", Content: ContentBlock{Type: "text", Text: text}},
		}, nil

	case "setup_reverse_tunnel":
		method := args["method"]
		iranIP := args["iran_ip"]
		kharejIP := args["kharej_ip"]
		if err := ValidateName(method); err != nil {
			return "", nil, fmt.Errorf("invalid method argument: %w", err)
		}
		if err := ValidateIPOrHost(iranIP); err != nil {
			return "", nil, fmt.Errorf("invalid iran_ip argument: %w", err)
		}
		if err := ValidateIPOrHost(kharejIP); err != nil {
			return "", nil, fmt.Errorf("invalid kharej_ip argument: %w", err)
		}
		text := fmt.Sprintf(
			"Plan and validate a Reverse %s tunnel between Iran (%s) and Kharej (%s):\n"+
				"1. Call ctunnel_list_protocols(mode=\"reverse\") to confirm %s supports Reverse mode and check required parameters (ports, pinned TLS, etc.).\n"+
				"2. Call ctunnel_list_tunnels() to avoid port or index collisions.\n"+
				"3. Run ctunnel_create_tunnel with dry_run=true on the Iran side (role=\"iran\", method=%q, reverse=true, local_ip=%q, remote_ip=%q).\n"+
				"4. Review the validated plan with the user before applying with dry_run=false, then generate the peer pairing link via ctunnel_setup_link_generate.",
			method, iranIP, kharejIP, method, method, iranIP, kharejIP,
		)
		return "Plan a reverse C-Tunnel link", []PromptMessage{
			{Role: "user", Content: ContentBlock{Type: "text", Text: text}},
		}, nil

	case "audit_server_resources":
		text := "Audit this C-Tunnel server's resources and runtime health:\n" +
			"1. Call ctunnel_system_status() to review CPU, RAM, swap, disk, load average, and panel/agent/proxy states.\n" +
			"2. Call ctunnel_traffic_stats(window=\"24h\") to inspect cumulative usage, live throughput, and tunnel quotas.\n" +
			"3. Call ctunnel_list_tunnels() and inspect effective GOMEMLIMIT and uptime for active tunnels.\n" +
			"4. Call ctunnel_kernel_routes() to verify ct-* interface health and check for legacy proto 77 routes.\n" +
			"5. Call ctunnel_check_update() and report any resource pressure or recommended tuning."
		return "Audit C-Tunnel server resources", []PromptMessage{
			{Role: "user", Content: ContentBlock{Type: "text", Text: text}},
		}, nil

	default:
		return "", nil, fmt.Errorf("unknown prompt %q", name)
	}
}
