package mcp

import (
	"regexp"
	"strings"

	"ctunnel/pkg/catalog"
)

var (
	tgTokenRE    = regexp.MustCompile(`\b[0-9]{5,15}:[A-Za-z0-9_-]{30,60}\b`)
	pemKeyRE     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	bearerAuthRE = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?bearer\s+)[^\s"',}]+`)
	kvSecretRE   = regexp.MustCompile(`(?i)((?:secret|token|password|passwd|panel_code|totp_secret|api_key|private_key|wg_private|ipsec_key_in|ipsec_key_out|ct_token)["']?\s*[:=]\s*["']?)[^\s"',}]+`)
	setupLinkRE  = regexp.MustCompile(`ctunnel://[A-Za-z0-9_-]+`)
)

// RedactedTunnel mirrors catalog.TunnelConfig without exposing the raw secret token.
type RedactedTunnel struct {
	Name             string   `json:"name"`
	Role             string   `json:"role"`
	Method           string   `json:"method"`
	Index            int      `json:"index"`
	LocalIP          string   `json:"local_ip"`
	RemoteIP         string   `json:"remote_ip"`
	LocalAlternates  []string `json:"local_alternates,omitempty"`
	RemoteAlternates []string `json:"remote_alternates,omitempty"`
	TunLocal4        string   `json:"tun_local4,omitempty"`
	TunRemote4       string   `json:"tun_remote4,omitempty"`
	CarrierLocal6    string   `json:"carrier_local6,omitempty"`
	CarrierRemote6   string   `json:"carrier_remote6,omitempty"`
	Port             int      `json:"port"`
	MTU              int      `json:"mtu"`
	TokenSet         bool     `json:"token_set"`
	TokenPreview     string   `json:"token_preview,omitempty"`
	Token            string   `json:"token"`
	GREKey           uint32   `json:"gre_key,omitempty"`
	VNI              uint32   `json:"vni,omitempty"`
	TunnelID         uint16   `json:"tunnel_id,omitempty"`
	Lanes            int      `json:"lanes,omitempty"`
	RateMbps         int      `json:"rate_mbps,omitempty"`
	Padding          int      `json:"padding,omitempty"`
	Reverse          bool     `json:"reverse,omitempty"`
	Carrier          bool     `json:"carrier,omitempty"`
	DirectL4         bool     `json:"direct_l4,omitempty"`
	NoInterface      bool     `json:"no_interface,omitempty"`
	Profile          string   `json:"profile,omitempty"`
	Ports            []string `json:"ports,omitempty"`
	SNI              string   `json:"sni,omitempty"`
	StreamTLS        bool     `json:"stream_tls,omitempty"`
	StreamPin        string   `json:"stream_pin,omitempty"`
	StreamPadding    int      `json:"stream_padding,omitempty"`
	StreamJitterMS   int      `json:"stream_jitter_ms,omitempty"`
	StreamEdge       string   `json:"stream_edge,omitempty"`
	QUICObfuscate    bool     `json:"quic_obfuscate,omitempty"`
	QUICCongestion   string   `json:"quic_congestion,omitempty"`
	FECMode          string   `json:"fec_mode,omitempty"`
	SendRealClientIP bool     `json:"send_real_client_ip,omitempty"`
	FakeTCPHandshake bool     `json:"faketcp_handshake,omitempty"`
	FakeTCPRSTGuard  *bool    `json:"faketcp_rst_guard,omitempty"`
	BackupMethod     string   `json:"backup_method,omitempty"`
	BackupPort       int      `json:"backup_port,omitempty"`
	QuotaGB          float64  `json:"quota_gb,omitempty"`
	QuotaOverride    bool     `json:"quota_override,omitempty"`
	QuotaStopped     bool     `json:"quota_stopped,omitempty"`
}

// TokenPreview returns a safe non-reversible prefix indicator for a configured secret.
func TokenPreview(token string) string {
	t := strings.TrimSpace(token)
	if t == "" {
		return ""
	}
	if len(t) <= 6 {
		return "[REDACTED]"
	}
	return t[:6] + "…"
}

// RedactTunnel converts tc into a secret-safe view. When includeSecret is true,
// the raw token is preserved; otherwise it is replaced with "[REDACTED]".
func RedactTunnel(tc catalog.TunnelConfig, includeSecret bool) RedactedTunnel {
	out := RedactedTunnel{
		Name:             tc.Name,
		Role:             tc.Role,
		Method:           tc.Method,
		Index:            tc.Index,
		LocalIP:          tc.LocalIP,
		RemoteIP:         tc.RemoteIP,
		LocalAlternates:  append([]string(nil), tc.LocalAlternates...),
		RemoteAlternates: append([]string(nil), tc.RemoteAlternates...),
		TunLocal4:        tc.TunLocal4,
		TunRemote4:       tc.TunRemote4,
		CarrierLocal6:    tc.CarrierLocal6,
		CarrierRemote6:   tc.CarrierRemote6,
		Port:             tc.Port,
		MTU:              tc.MTU,
		TokenSet:         strings.TrimSpace(tc.Token) != "",
		TokenPreview:     TokenPreview(tc.Token),
		Token:            "[REDACTED]",
		GREKey:           tc.GREKey,
		VNI:              tc.VNI,
		TunnelID:         tc.TunnelID,
		Lanes:            tc.Lanes,
		RateMbps:         tc.RateMbps,
		Padding:          tc.Padding,
		Reverse:          tc.Reverse,
		Carrier:          tc.Carrier,
		DirectL4:         tc.DirectL4,
		NoInterface:      tc.NoInterface,
		Profile:          catalog.EffectiveProfile(tc),
		Ports:            append([]string(nil), tc.Ports...),
		SNI:              tc.SNI,
		StreamTLS:        tc.StreamTLS,
		StreamPin:        tc.StreamPin,
		StreamPadding:    tc.StreamPadding,
		StreamJitterMS:   tc.StreamJitterMS,
		StreamEdge:       tc.StreamEdge,
		QUICObfuscate:    tc.QUICObfuscate,
		QUICCongestion:   tc.QUICCongestion,
		FECMode:          tc.FECMode,
		SendRealClientIP: tc.SendRealClientIP,
		FakeTCPHandshake: tc.FakeTCPHandshake,
		FakeTCPRSTGuard:  tc.FakeTCPRSTGuard,
		BackupMethod:     tc.BackupMethod,
		BackupPort:       tc.BackupPort,
		QuotaGB:          tc.QuotaGB,
		QuotaOverride:    tc.QuotaOverride,
		QuotaStopped:     tc.QuotaStopped,
	}
	if !out.TokenSet {
		out.Token = ""
	} else if includeSecret {
		out.Token = tc.Token
	}
	return out
}

// RedactText scrubs known secret literals, PEM private keys, Telegram bot tokens,
// bearer tokens, setup links, and secret key=value assignments from text.
func RedactText(s string, knownSecrets ...string) string {
	if s == "" {
		return ""
	}
	out := s
	for _, sec := range knownSecrets {
		sec = strings.TrimSpace(sec)
		if len(sec) >= 6 {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	out = pemKeyRE.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	out = tgTokenRE.ReplaceAllString(out, "[REDACTED_TG_TOKEN]")
	out = bearerAuthRE.ReplaceAllString(out, "${1}[REDACTED]")
	out = kvSecretRE.ReplaceAllString(out, "${1}[REDACTED]")
	out = setupLinkRE.ReplaceAllString(out, "ctunnel://[REDACTED]")
	return out
}
