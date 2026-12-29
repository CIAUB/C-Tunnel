package mcp

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"ctunnel/pkg/conntest"
	"ctunnel/pkg/tunnel"
)

var (
	generalNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	tunnelNameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	panelPathRE   = regexp.MustCompile(`^/[A-Za-z0-9][A-Za-z0-9_-]{5,63}$`)
	domainLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	repoSlugRE    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// ValidateName enforces strict identifier characters with no traversal sequences.
func ValidateName(name string) error {
	if name == "" || !generalNameRE.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid name %q: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ without '..'", name)
	}
	return nil
}

// ValidateTunnelName enforces C-Tunnel's Linux interface-safe tunnel name rules.
func ValidateTunnelName(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if len(name) > tunnel.MaxNameLen || !tunnelNameRE.MatchString(name) {
		return fmt.Errorf("invalid tunnel name %q: must be 1-%d lowercase chars [a-z0-9-]", name, tunnel.MaxNameLen)
	}
	return nil
}

// ValidateUnitName maps a short alias ("panel", "agent", "proxy"), an explicit
// allowlisted C-Tunnel unit, or a tunnel name to its canonical systemd unit.
func ValidateUnitName(raw string, unitForTunnel func(name string) (string, error)) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", errors.New("unit name is required")
	}
	switch strings.ToLower(u) {
	case "panel", "ctunnel-panel", "ctunnel-panel.service":
		return "ctunnel-panel.service", nil
	case "agent", "ctunnel-agent", "ctunnel-agent.service":
		return "ctunnel-agent.service", nil
	case "proxy", "ctunnel-proxy", "ctunnel-proxy.service":
		return "ctunnel-proxy.service", nil
	}
	if strings.HasPrefix(u, "ctunnel@") || strings.HasPrefix(u, "ctunnel-engine@") || strings.HasPrefix(u, "ctunnel-watchdog@") {
		if !strings.HasSuffix(u, ".service") {
			u += ".service"
		}
		prefix, rest, _ := strings.Cut(u, "@")
		name := strings.TrimSuffix(rest, ".service")
		if err := ValidateTunnelName(name); err != nil {
			return "", fmt.Errorf("invalid unit %q: %w", raw, err)
		}
		return prefix + "@" + name + ".service", nil
	}
	if err := ValidateTunnelName(u); err != nil {
		return "", fmt.Errorf("unsupported unit %q (use panel, agent, proxy, or a valid tunnel name)", raw)
	}
	if unitForTunnel != nil {
		return unitForTunnel(u)
	}
	return "ctunnel@" + u + ".service", nil
}

// ValidateIPOrHost validates an IPv4/IPv6 literal or DNS hostname.
func ValidateIPOrHost(host string) error {
	h := strings.TrimSpace(host)
	if !conntest.ValidHost(h) {
		return fmt.Errorf("invalid IP or hostname %q", host)
	}
	return nil
}

// ValidateHostPort validates a host:port endpoint strictly.
func ValidateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid host:port %q", addr)
	}
	if err := ValidateIPOrHost(host); err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("invalid port in %q", addr)
	}
	return ValidatePort(port)
}

// ValidatePort verifies port is in 1..65535.
func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d out of range (1-65535)", port)
	}
	return nil
}

// ValidateSafePath rejects empty paths, null bytes, control chars, and '..' traversal segments.
func ValidateSafePath(p string) error {
	if p == "" || strings.ContainsRune(p, '\x00') {
		return errors.New("path must be non-empty and contain no null bytes")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return errors.New("path contains invalid control characters")
		}
	}
	if strings.Contains(p, `\`) {
		return errors.New("path must use forward slashes")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q must not contain '..' traversal segments", p)
		}
	}
	cleaned := filepath.Clean(p)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("path %q escapes root", p)
	}
	return nil
}

// ValidatePanelBasePath matches pkg/webpanel's panel base path format.
func ValidatePanelBasePath(p string) error {
	if !panelPathRE.MatchString(p) {
		return errors.New("base_path must start with '/' and contain 6-64 letters, digits, underscores, or hyphens")
	}
	return nil
}

// ValidateDomain matches pkg/webpanel's domain label validation.
func ValidateDomain(d string) error {
	if d == "" {
		return nil
	}
	d = strings.ToLower(strings.TrimSpace(d))
	if len(d) > 253 {
		return errors.New("domain exceeds 253 characters")
	}
	for _, label := range strings.Split(d, ".") {
		if !domainLabelRE.MatchString(label) {
			return errors.New("domain must be a hostname without scheme, port, or path")
		}
	}
	return nil
}

// ValidateAllowedIPs validates a comma-separated list of IP addresses or CIDRs.
func ValidateAllowedIPs(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	norm := make([]string, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			_, cidr, err := net.ParseCIDR(p)
			if err != nil {
				return "", fmt.Errorf("invalid CIDR %q in allowed_ips", p)
			}
			norm = append(norm, cidr.String())
		} else {
			ip := net.ParseIP(p)
			if ip == nil {
				return "", fmt.Errorf("invalid IP %q in allowed_ips", p)
			}
			norm = append(norm, ip.String())
		}
	}
	return strings.Join(norm, ","), nil
}

// IsLoopbackHost reports whether host is localhost, 127.0.0.0/8, or ::1.
func IsLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateRepoSlug verifies owner/repo format for GitHub release checks.
func ValidateRepoSlug(slug string) error {
	if !repoSlugRE.MatchString(slug) || strings.Contains(slug, "..") {
		return fmt.Errorf("invalid repository slug %q", slug)
	}
	return nil
}
