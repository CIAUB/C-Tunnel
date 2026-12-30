package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/atomicfile"
	"ctunnel/pkg/catalog"
	"ctunnel/pkg/conntest"
	"ctunnel/pkg/hostip"
	"ctunnel/pkg/notify"
	"ctunnel/pkg/sysinfo"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/version"
	"ctunnel/pkg/webpanel"
)

const (
	defaultLogLines  = 50
	maxLogLines      = 200
	updateHTTPMaxLen = 64 << 10
)

var trafficWindowMinutes = map[string]int{
	"5m":  5,
	"15m": 15,
	"6h":  360,
	"12h": 720,
	"24h": 1440,
	"7d":  10080,
	"30d": 43200,
}

var trafficHistorySeries = map[int]struct {
	series int
	step   time.Duration
}{
	5:     {series: 15, step: 4 * time.Second},
	15:    {series: 15, step: 4 * time.Second},
	360:   {series: 360, step: time.Minute},
	720:   {series: 720, step: 2 * time.Minute},
	1440:  {series: 1440, step: 4 * time.Minute},
	10080: {series: 10080, step: 30 * time.Minute},
	43200: {series: 43200, step: 2 * time.Hour},
}

// SystemStatus summarizes server health and C-Tunnel service states.
type SystemStatus struct {
	Version           string            `json:"version"`
	Hostname          string            `json:"hostname"`
	OS                string            `json:"os"`
	UptimeSec         int64             `json:"uptime_sec"`
	Cores             int               `json:"cores"`
	CPUPct            float64           `json:"cpu_pct"`
	MemUsed           uint64            `json:"mem_used"`
	MemTotal          uint64            `json:"mem_total"`
	DiskUsed          uint64            `json:"disk_used"`
	DiskTotal         uint64            `json:"disk_total"`
	SwapUsed          uint64            `json:"swap_used"`
	SwapTotal         uint64            `json:"swap_total"`
	Load              [3]float64        `json:"load"`
	IPv4              string            `json:"ipv4,omitempty"`
	IPv6              string            `json:"ipv6,omitempty"`
	LocalIPv4s        []string          `json:"local_ipv4s,omitempty"`
	LocalIPv6s        []string          `json:"local_ipv6s,omitempty"`
	Services          map[string]string `json:"services"`
	TunnelCount       int               `json:"tunnel_count"`
	ActiveTunnelCount int               `json:"active_tunnel_count"`
	ReadOnly          bool              `json:"read_only"`
}

// TunnelRuntime holds live state for a single tunnel.
type TunnelRuntime struct {
	Unit               string             `json:"unit"`
	Dev                string             `json:"dev"`
	Service            string             `json:"service"`
	SubState           string             `json:"sub_state,omitempty"`
	LinkUp             bool               `json:"link_up"`
	Up                 bool               `json:"up"`
	ActiveMethod       string             `json:"active_method"`
	OnBackup           bool               `json:"on_backup,omitempty"`
	ActiveLocalIP      string             `json:"active_local_ip,omitempty"`
	ActiveRemoteIP     string             `json:"active_remote_ip,omitempty"`
	ActivePort         int                `json:"active_port,omitempty"`
	RxBytes            uint64             `json:"rx_bytes"`
	TxBytes            uint64             `json:"tx_bytes"`
	UptimeSec          *uint64            `json:"uptime_sec,omitempty"`
	L4Links            int                `json:"l4_links,omitempty"`
	EffectiveProfile   string             `json:"effective_profile"`
	Selection          tunnel.Selection   `json:"selection"`
	ActiveLanes        []string           `json:"active_lanes,omitempty"`
	EffectiveGoMemLim  string             `json:"effective_gomemlimit,omitempty"`
	Quota              tunnel.QuotaInfo   `json:"quota"`
	Ping               *tunnel.PingResult `json:"ping,omitempty"`
	AtlasPath          string             `json:"atlas_path,omitempty"`
	AtlasSwitches      uint64             `json:"atlas_switches,omitempty"`
	AtlasMemoryLimit   uint64             `json:"atlas_memory_limit,omitempty"`
	AtlasBackpressure  uint64             `json:"atlas_backpressure,omitempty"`
	AtlasBufferBytes   uint64             `json:"atlas_buffer_bytes,omitempty"`
	AtlasBufferLimit   uint64             `json:"atlas_buffer_limit,omitempty"`
	AtlasUDPQueuedByte uint64             `json:"atlas_udp_queued_bytes,omitempty"`
}

// TunnelTrafficEntry reports cumulative totals and live rates for one tunnel.
type TunnelTrafficEntry struct {
	Name      string           `json:"name"`
	Method    string           `json:"method"`
	Role      string           `json:"role"`
	RxBytes   uint64           `json:"rx_bytes"`
	TxBytes   uint64           `json:"tx_bytes"`
	RateValid bool             `json:"rate_valid"`
	LiveRxBps float64          `json:"live_rx_bps"`
	LiveTxBps float64          `json:"live_tx_bps"`
	Quota     tunnel.QuotaInfo `json:"quota"`
}

// TrafficHistoryPoint represents a single bucket from panel-traffic.json.
type TrafficHistoryPoint struct {
	EndMS  int64   `json:"end_ms"`
	RxMbps float64 `json:"rx_mbps"`
	TxMbps float64 `json:"tx_mbps"`
	Gap    bool    `json:"gap,omitempty"`
}

// TrafficStatsResult aggregates server-wide and per-tunnel traffic telemetry.
type TrafficStatsResult struct {
	Window          string                `json:"window"`
	TotalRxBytes    uint64                `json:"total_rx_bytes"`
	TotalTxBytes    uint64                `json:"total_tx_bytes"`
	ArchivedRxBytes uint64                `json:"archived_rx_bytes"`
	ArchivedTxBytes uint64                `json:"archived_tx_bytes"`
	LiveRxRateBps   float64               `json:"live_rx_rate_bps"`
	LiveTxRateBps   float64               `json:"live_tx_rate_bps"`
	BucketSeconds   float64               `json:"bucket_seconds"`
	Tunnels         []TunnelTrafficEntry  `json:"tunnels"`
	History         []TrafficHistoryPoint `json:"history"`
}

// TunnelPatch contains optional updates applied to an existing tunnel.
type TunnelPatch struct {
	LocalIP          *string  `json:"local_ip,omitempty"`
	RemoteIP         *string  `json:"remote_ip,omitempty"`
	Port             *int     `json:"port,omitempty"`
	MTU              *int     `json:"mtu,omitempty"`
	Profile          *string  `json:"profile,omitempty"`
	Ports            []string `json:"ports,omitempty"`
	HasPorts         bool     `json:"-"`
	Lanes            *int     `json:"lanes,omitempty"`
	SNI              *string  `json:"sni,omitempty"`
	Token            *string  `json:"token,omitempty"`
	StreamTLS        *bool    `json:"stream_tls,omitempty"`
	StreamPin        *string  `json:"stream_pin,omitempty"`
	StreamPadding    *int     `json:"stream_padding,omitempty"`
	StreamJitterMS   *int     `json:"stream_jitter_ms,omitempty"`
	StreamEdge       *string  `json:"stream_edge,omitempty"`
	QUICObfuscate    *bool    `json:"quic_obfuscate,omitempty"`
	QUICCongestion   *string  `json:"quic_congestion,omitempty"`
	FECMode          *string  `json:"fec_mode,omitempty"`
	SendRealClientIP *bool    `json:"send_real_client_ip,omitempty"`
	FakeTCPHandshake *bool    `json:"faketcp_handshake,omitempty"`
	FakeTCPRSTGuard  *bool    `json:"faketcp_rst_guard,omitempty"`
	BackupMethod     *string  `json:"backup_method,omitempty"`
	BackupPort       *int     `json:"backup_port,omitempty"`
	QuotaGB          *float64 `json:"quota_gb,omitempty"`
	RateMbps         *int     `json:"rate_mbps,omitempty"`
	Padding          *int     `json:"padding,omitempty"`
	Restart          bool     `json:"restart"`
}

// TunnelPlanResult describes the outcome (or dry-run plan) of create/update.
type TunnelPlanResult struct {
	DryRun  bool           `json:"dry_run"`
	Applied bool           `json:"applied"`
	Started bool           `json:"started,omitempty"`
	Action  string         `json:"action"`
	Unit    string         `json:"unit"`
	Dev     string         `json:"dev"`
	Tunnel  RedactedTunnel `json:"tunnel"`
	Changes []string       `json:"changes,omitempty"`
	Warning string         `json:"warning,omitempty"`
}

// TunnelActionResult reports the outcome of a lifecycle action on a tunnel.
type TunnelActionResult struct {
	Name    string `json:"name"`
	Unit    string `json:"unit"`
	Action  string `json:"action"`
	Service string `json:"service"`
	Note    string `json:"note,omitempty"`
}

// KernelInterface describes a C-Tunnel network interface.
type KernelInterface struct {
	Name       string   `json:"name"`
	OperState  string   `json:"operstate"`
	MTU        int      `json:"mtu"`
	Flags      []string `json:"flags,omitempty"`
	Kind       string   `json:"kind,omitempty"`
	TxQueueLen int      `json:"tx_queue_len,omitempty"`
}

// KernelNexthop describes a multipath route nexthop.
type KernelNexthop struct {
	Dev     string `json:"dev,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Weight  int    `json:"weight,omitempty"`
}

// KernelRoute describes an IP route involving C-Tunnel interfaces.
type KernelRoute struct {
	Family    string          `json:"family"`
	Dst       string          `json:"dst"`
	Dev       string          `json:"dev,omitempty"`
	Protocol  string          `json:"protocol,omitempty"`
	ProtoKind string          `json:"proto_kind"` // "static", "legacy_77", or "other"
	Src       string          `json:"src,omitempty"`
	Metric    int             `json:"metric,omitempty"`
	Nexthops  []KernelNexthop `json:"nexthops,omitempty"`
}

// KernelRoutesSummary aggregates link and route protocol counts.
type KernelRoutesSummary struct {
	InterfaceCount      int  `json:"interface_count"`
	UpInterfaces        int  `json:"up_interfaces"`
	StaticRoutes        int  `json:"static_routes"`
	LegacyProto77Routes int  `json:"legacy_proto77_routes"`
	OtherRoutes         int  `json:"other_routes"`
	HasLegacyProto77    bool `json:"has_legacy_proto77"`
}

// KernelRoutesResult holds kernel inspection output.
type KernelRoutesResult struct {
	Interfaces []KernelInterface   `json:"interfaces"`
	Routes     []KernelRoute       `json:"routes"`
	Summary    KernelRoutesSummary `json:"summary"`
	Warning    string              `json:"warning,omitempty"`
}

// ServiceLogsResult holds bounded, redacted journald log output.
type ServiceLogsResult struct {
	Unit     string   `json:"unit"`
	LinesReq int      `json:"lines_requested"`
	Lines    []string `json:"lines"`
	Redacted bool     `json:"redacted"`
}

// PanelStatusResult reports secret-safe web panel configuration and state.
type PanelStatusResult struct {
	Service        string   `json:"service"`
	Port           int      `json:"port"`
	BasePath       string   `json:"base_path,omitempty"`
	Domain         string   `json:"domain,omitempty"`
	TLSEnabled     bool     `json:"tls_enabled"`
	TOTPEnabled    bool     `json:"totp_enabled"`
	AllowedIPs     string   `json:"allowed_ips,omitempty"`
	SessionMinutes int      `json:"session_minutes,omitempty"`
	PanelURL       string   `json:"panel_url,omitempty"`
	Initialized    bool     `json:"initialized"`
	Notes          []string `json:"notes,omitempty"`
}

// PanelConfigPatch specifies configurable web panel settings.
type PanelConfigPatch struct {
	Port           *int    `json:"port,omitempty"`
	BasePath       *string `json:"base_path,omitempty"`
	Domain         *string `json:"domain,omitempty"`
	AllowedIPs     *string `json:"allowed_ips,omitempty"`
	SessionMinutes *int    `json:"session_minutes,omitempty"`
	Theme          *string `json:"theme,omitempty"`
	Lang           *string `json:"lang,omitempty"`
}

// TempLinkResult holds a short-lived signed login link.
type TempLinkResult struct {
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	TTLSec    int       `json:"ttl_sec"`
	AdminID   int64     `json:"admin_id"`
}

// TelegramStatusResult reports secret-safe Telegram bot config and status.
type TelegramStatusResult struct {
	Configured         bool          `json:"configured"`
	TokenMasked        string        `json:"token_masked,omitempty"`
	ChatID             string        `json:"chat_id,omitempty"`
	Admins             []int64       `json:"admins"`
	MiniAppURL         string        `json:"mini_app_url,omitempty"`
	ResolvedMiniAppURL string        `json:"resolved_mini_app_url,omitempty"`
	AutoBackupHours    int           `json:"auto_backup_hours"`
	Down               bool          `json:"down"`
	Failover           bool          `json:"failover"`
	Restart            bool          `json:"restart"`
	Daily              bool          `json:"daily"`
	DailyAt            string        `json:"daily_at"`
	Lang               string        `json:"lang"`
	AgentService       string        `json:"agent_service"`
	BotStatus          notify.Status `json:"bot_status"`
}

// TelegramConfigPatch specifies updates to Telegram bot configuration.
type TelegramConfigPatch struct {
	Token           *string `json:"token,omitempty"`
	ChatID          *string `json:"chat_id,omitempty"`
	Admins          []int64 `json:"admins,omitempty"`
	HasAdmins       bool    `json:"-"`
	MiniAppURL      *string `json:"mini_app_url,omitempty"`
	AutoBackupHours *int    `json:"auto_backup_hours,omitempty"`
	Down            *bool   `json:"down,omitempty"`
	Failover        *bool   `json:"failover,omitempty"`
	Restart         *bool   `json:"restart,omitempty"`
	Daily           *bool   `json:"daily,omitempty"`
	DailyAt         *string `json:"daily_at,omitempty"`
	Lang            *string `json:"lang,omitempty"`
	Remove          bool    `json:"remove,omitempty"`
}

// TelegramHealthResult summarizes Telegram bot diagnostics.
type TelegramHealthResult struct {
	Configured   bool          `json:"configured"`
	AgentService string        `json:"agent_service"`
	BotReachable bool          `json:"bot_reachable"`
	BotUsername  string        `json:"bot_username,omitempty"`
	TestSent     bool          `json:"test_sent,omitempty"`
	Error        string        `json:"error,omitempty"`
	BotStatus    notify.Status `json:"bot_status"`
}

// BackupTunnelSummary describes one tunnel entry in a backup archive without exposing its secret.
type BackupTunnelSummary struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	Method       string `json:"method"`
	Reverse      bool   `json:"reverse,omitempty"`
	TokenPreview string `json:"token_preview,omitempty"`
	RxBytes      uint64 `json:"rx_bytes"`
	TxBytes      uint64 `json:"tx_bytes"`
}

// BackupExportResult summarizes an exported backup archive.
type BackupExportResult struct {
	Format      string                `json:"format"`
	Version     string                `json:"version"`
	Created     time.Time             `json:"created"`
	TunnelCount int                   `json:"tunnel_count"`
	Tunnels     []BackupTunnelSummary `json:"tunnels"`
	ArchivedRx  uint64                `json:"archived_rx"`
	ArchivedTx  uint64                `json:"archived_tx"`
	TotalRx     uint64                `json:"total_rx"`
	TotalTx     uint64                `json:"total_tx"`
	SizeBytes   int                   `json:"size_bytes"`
	SHA256      string                `json:"sha256"`
	WrittenPath string                `json:"written_path,omitempty"`
}

// BackupRestoreResult describes a dry-run plan or executed backup restore.
type BackupRestoreResult struct {
	DryRun         bool     `json:"dry_run"`
	Applied        bool     `json:"applied"`
	Format         string   `json:"format"`
	BackupVersion  string   `json:"backup_version,omitempty"`
	Created        []string `json:"created"`
	Overwritten    []string `json:"overwritten"`
	Skipped        []string `json:"skipped"`
	Failed         []string `json:"failed"`
	Warnings       []string `json:"warnings,omitempty"`
	RestoredRx     uint64   `json:"restored_rx"`
	RestoredTx     uint64   `json:"restored_tx"`
	TotalCumRx     uint64   `json:"total_cum_rx"`
	TotalCumTx     uint64   `json:"total_cum_tx"`
	TrafficEntries int      `json:"traffic_entries"`
}

// UpdateCheckResult reports whether a newer C-Tunnel release is available.
type UpdateCheckResult struct {
	Current         string    `json:"current"`
	Latest          string    `json:"latest"`
	Repo            string    `json:"repo"`
	UpdateAvailable bool      `json:"update_available"`
	URL             string    `json:"url,omitempty"`
	CheckedAt       time.Time `json:"checked_at"`
	Error           string    `json:"error,omitempty"`
}

// Backend abstracts all host, store, service, network, and panel operations for testability.
type Backend interface {
	SystemInfo() (SystemStatus, error)
	LoadStoreReadOnly() (*catalog.Store, error)
	GetTunnelRuntime(tcs []catalog.TunnelConfig, includePing bool) []TunnelRuntime
	TrafficStats(window string) (TrafficStatsResult, error)
	CreateTunnel(tc catalog.TunnelConfig, start, dryRun bool) (TunnelPlanResult, error)
	UpdateTunnel(name string, patch TunnelPatch, dryRun bool) (TunnelPlanResult, error)
	TunnelAction(name, action string) (TunnelActionResult, error)
	DeleteTunnel(name string) error
	ConnectionTest(ctx context.Context, spec conntest.VerifySpec) conntest.VerifyResult
	KernelRoutes(nameFilter string) (KernelRoutesResult, error)
	ServiceLogs(unit string, lines int) (ServiceLogsResult, error)
	PanelStatus() (PanelStatusResult, error)
	PanelConfigure(patch PanelConfigPatch) (PanelStatusResult, error)
	PanelServiceAction(action string) (string, error)
	PanelTempLink(ttl time.Duration) (TempLinkResult, error)
	TelegramStatus() (TelegramStatusResult, error)
	TelegramConfigure(patch TelegramConfigPatch) (TelegramStatusResult, error)
	TelegramRestart() (string, error)
	TelegramHealthCheck(ctx context.Context, sendTest bool) (TelegramHealthResult, error)
	ExportBackup(outputPath string, allowCheckpoint bool) (BackupExportResult, error)
	RestoreBackup(data []byte, overwrite, dryRun bool) (BackupRestoreResult, error)
	CheckUpdate(ctx context.Context) (UpdateCheckResult, error)
}

type rateSample struct {
	rx, tx uint64
}

// SystemBackend executes operations directly against C-Tunnel's native Go packages and OS tools.
type SystemBackend struct {
	StoreDir string
	sampler  sysinfo.Sampler
	rateMu   sync.Mutex
	lastAt   time.Time
	lastRate map[string]rateSample
}

// NewSystemBackend returns a Backend operating on storeDir.
func NewSystemBackend(storeDir string) *SystemBackend {
	return &SystemBackend{
		StoreDir: storeDir,
		lastRate: make(map[string]rateSample),
	}
}

func (b *SystemBackend) loadStoreReadOnly() (*catalog.Store, error) {
	st := &catalog.Store{Dir: b.StoreDir, GitHubRepo: catalog.DefaultGitHubRepo, PanelPort: catalog.DefaultPanelPort}
	raw, err := os.ReadFile(filepath.Join(b.StoreDir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("%s/state.json is corrupt: %w", b.StoreDir, err)
	}
	st.Dir = b.StoreDir
	if st.GitHubRepo == "" {
		st.GitHubRepo = catalog.DefaultGitHubRepo
	}
	if st.PanelPort <= 0 {
		st.PanelPort = catalog.DefaultPanelPort
	}
	for i := range st.Tunnels {
		if strings.TrimSpace(st.Tunnels[i].Profile) == "" {
			st.Tunnels[i].Profile = catalog.EffectiveProfile(st.Tunnels[i])
		}
	}
	return st, nil
}

// LoadStoreReadOnly implements Backend.
func (b *SystemBackend) LoadStoreReadOnly() (*catalog.Store, error) {
	return b.loadStoreReadOnly()
}

func (b *SystemBackend) systemdActiveState(unit string) string {
	out, err := tunnel.Run("systemctl", "is-active", unit)
	s := strings.TrimSpace(out)
	if s == "" || len(s) > 32 || strings.ContainsAny(s, " \t\n") {
		if err != nil {
			return "unknown"
		}
		return "unknown"
	}
	return s
}

func (b *SystemBackend) systemdShow(unit string, props ...string) map[string]string {
	args := []string{"show"}
	for _, p := range props {
		args = append(args, "-p", p)
	}
	args = append(args, "--", unit)
	out, err := tunnel.Run("systemctl", args...)
	if err != nil && out == "" {
		return map[string]string{}
	}
	res := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			res[k] = v
		}
	}
	return res
}

// SystemInfo implements Backend.
func (b *SystemBackend) SystemInfo() (SystemStatus, error) {
	snap := b.sampler.Sample()
	st, err := b.loadStoreReadOnly()
	if err != nil {
		return SystemStatus{}, err
	}
	statuses := tunnel.GetStatusesWithUptime(st.Tunnels)
	activeCount := 0
	for _, s := range statuses {
		if s.Service == "active" {
			activeCount++
		}
	}
	return SystemStatus{
		Version:    version.Version,
		Hostname:   snap.Hostname,
		OS:         snap.OS,
		UptimeSec:  snap.UptimeSec,
		Cores:      snap.Cores,
		CPUPct:     snap.CPUPct,
		MemUsed:    snap.MemUsed,
		MemTotal:   snap.MemTotal,
		DiskUsed:   snap.DiskUsed,
		DiskTotal:  snap.DiskTotal,
		SwapUsed:   snap.SwapUsed,
		SwapTotal:  snap.SwapTotal,
		Load:       snap.Load,
		IPv4:       snap.IPv4,
		IPv6:       snap.IPv6,
		LocalIPv4s: hostip.Local4List(),
		LocalIPv6s: hostip.Local6List(),
		Services: map[string]string{
			"panel": b.systemdActiveState("ctunnel-panel.service"),
			"agent": b.systemdActiveState("ctunnel-agent.service"),
			"proxy": b.systemdActiveState("ctunnel-proxy.service"),
		},
		TunnelCount:       len(st.Tunnels),
		ActiveTunnelCount: activeCount,
	}, nil
}

// GetTunnelRuntime implements Backend.
func (b *SystemBackend) GetTunnelRuntime(tcs []catalog.TunnelConfig, includePing bool) []TunnelRuntime {
	statuses := tunnel.GetStatusesWithUptime(tcs)
	out := make([]TunnelRuntime, len(tcs))
	for i, tc := range tcs {
		unit := tunnel.Unit(tc)
		dev := tunnel.Dev(tc.Name)
		s := statuses[i]
		eff := tunnel.Effective(tc)
		rt := TunnelRuntime{
			Unit:               unit,
			Dev:                dev,
			Service:            s.Service,
			LinkUp:             s.LinkUp,
			Up:                 s.Up(),
			ActiveMethod:       s.Method,
			OnBackup:           s.OnBackup,
			ActiveLocalIP:      s.ActiveLocalIP,
			ActiveRemoteIP:     s.ActiveRemoteIP,
			ActivePort:         s.ActivePort,
			RxBytes:            s.RxBytes,
			TxBytes:            s.TxBytes,
			UptimeSec:          s.UptimeSec,
			EffectiveProfile:   tunnel.DisplayProfile(tc),
			Selection:          tunnel.ActiveSelection(tc.Name),
			Quota:              tunnel.QuotaStatus(tc),
			AtlasPath:          s.AtlasPath,
			AtlasSwitches:      s.AtlasSwitches,
			AtlasMemoryLimit:   s.AtlasMemoryLimit,
			AtlasBackpressure:  s.AtlasBackpressure,
			AtlasBufferBytes:   s.AtlasBufferBytes,
			AtlasBufferLimit:   s.AtlasBufferLimit,
			AtlasUDPQueuedByte: s.AtlasUDPQueuedBytes,
		}
		if eff.InterfaceLess() {
			rt.L4Links = tunnel.L4Links(tc.Name)
		} else {
			rt.ActiveLanes = discoverActiveLanes(dev)
		}
		if includePing {
			props := b.systemdShow(unit, "SubState", "Environment")
			rt.SubState = props["SubState"]
			rt.EffectiveGoMemLim = effectiveGoMemLimit(unit, eff.Method, props["Environment"], s.AtlasMemoryLimit)
			if s.Up() {
				pr := tunnel.MeasurePing(tc)
				rt.Ping = &pr
			}
		} else {
			rt.EffectiveGoMemLim = effectiveGoMemLimit(unit, eff.Method, "", s.AtlasMemoryLimit)
		}
		out[i] = rt
	}
	return out
}

func discoverActiveLanes(dev string) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	prefix := dev + "."
	var lanes []string
	for _, ifc := range ifaces {
		if ifc.Name == dev || strings.HasPrefix(ifc.Name, prefix) {
			if ifc.Flags&net.FlagUp != 0 {
				lanes = append(lanes, ifc.Name)
			}
		}
	}
	sort.Strings(lanes)
	return lanes
}

func effectiveGoMemLimit(unit, method, envLine string, atlasMemLimit uint64) string {
	for _, tok := range strings.Fields(envLine) {
		if v, ok := strings.CutPrefix(tok, "GOMEMLIMIT="); ok && v != "" {
			return v
		}
	}
	if atlasMemLimit > 0 {
		return fmt.Sprintf("%dMiB", atlasMemLimit>>20)
	}
	switch {
	case strings.HasPrefix(unit, "ctunnel-engine@"):
		return "adaptive"
	case unit == "ctunnel-panel.service":
		return "128MiB"
	case unit == "ctunnel-agent.service", unit == "ctunnel-proxy.service":
		return "96MiB"
	case method == catalog.MethodAtlas:
		return "512MiB"
	default:
		return ""
	}
}

// TrafficStats implements Backend.
func (b *SystemBackend) TrafficStats(window string) (TrafficStatsResult, error) {
	if window == "" {
		window = "15m"
	}
	minutes, ok := trafficWindowMinutes[window]
	if !ok {
		return TrafficStatsResult{}, fmt.Errorf("invalid window %q (use 5m, 15m, 6h, 12h, 24h, 7d, or 30d)", window)
	}
	st, err := b.loadStoreReadOnly()
	if err != nil {
		return TrafficStatsResult{}, err
	}
	now := time.Now()
	b.rateMu.Lock()
	dt := 0.0
	if !b.lastAt.IsZero() {
		dt = now.Sub(b.lastAt).Seconds()
	}
	b.lastAt = now
	entries := make([]TunnelTrafficEntry, 0, len(st.Tunnels))
	var sumRx, sumTx uint64
	var liveRx, liveTx float64
	seen := make(map[string]struct{}, len(st.Tunnels))
	for _, tc := range st.Tunnels {
		rx, tx := tunnel.TrafficTotal(tc.Name)
		sumRx += rx
		sumTx += tx
		seen[tc.Name] = struct{}{}
		entry := TunnelTrafficEntry{
			Name:    tc.Name,
			Method:  tc.Method,
			Role:    tc.Role,
			RxBytes: rx,
			TxBytes: tx,
			Quota:   tunnel.QuotaStatus(tc),
		}
		if prev, had := b.lastRate[tc.Name]; had && dt > 0 && rx >= prev.rx && tx >= prev.tx {
			entry.RateValid = true
			entry.LiveRxBps = float64(rx-prev.rx) / dt
			entry.LiveTxBps = float64(tx-prev.tx) / dt
			liveRx += entry.LiveRxBps
			liveTx += entry.LiveTxBps
		}
		b.lastRate[tc.Name] = rateSample{rx: rx, tx: tx}
		entries = append(entries, entry)
	}
	for name := range b.lastRate {
		if _, ok := seen[name]; !ok {
			delete(b.lastRate, name)
		}
	}
	b.rateMu.Unlock()

	spec := trafficHistorySeries[minutes]
	points := readTrafficHistoryWindow(b.StoreDir, minutes, spec.series, now)
	return TrafficStatsResult{
		Window:          window,
		TotalRxBytes:    sumRx + st.ArchivedRx,
		TotalTxBytes:    sumTx + st.ArchivedTx,
		ArchivedRxBytes: st.ArchivedRx,
		ArchivedTxBytes: st.ArchivedTx,
		LiveRxRateBps:   liveRx,
		LiveTxRateBps:   liveTx,
		BucketSeconds:   spec.step.Seconds(),
		Tunnels:         entries,
		History:         points,
	}, nil
}

func readTrafficHistoryWindow(storeDir string, minutes, series int, now time.Time) []TrafficHistoryPoint {
	path := filepath.Join(storeDir, "panel-traffic.json")
	f, err := os.Open(path)
	if err != nil {
		return []TrafficHistoryPoint{}
	}
	defer f.Close()
	var raw map[int][]struct {
		EndMS   int64   `json:"EndMS"`
		Seconds float64 `json:"Seconds"`
		RX      float64 `json:"RX"`
		TX      float64 `json:"TX"`
		Gap     bool    `json:"Gap"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&raw); err != nil {
		return []TrafficHistoryPoint{}
	}
	start := now.Add(-time.Duration(minutes) * time.Minute).UnixMilli()
	out := make([]TrafficHistoryPoint, 0, len(raw[series]))
	for _, b := range raw[series] {
		if b.EndMS < start || b.EndMS > now.UnixMilli() || b.Seconds <= 0 {
			continue
		}
		out = append(out, TrafficHistoryPoint{
			EndMS:  b.EndMS,
			RxMbps: b.RX,
			TxMbps: b.TX,
			Gap:    b.Gap,
		})
	}
	return out
}

func validateTunnelSelection(tc, old catalog.TunnelConfig) error {
	m, ok := catalog.LookupMethod(tc.Method)
	if !ok {
		return fmt.Errorf("unknown method %q", tc.Method)
	}
	if tc.DirectL4 && (!m.L4() || tc.Reverse) {
		return fmt.Errorf("invalid Direct L4 settings for %s", m.Name)
	}
	if tc.NoInterface && !m.SupportsNoInterface() {
		return fmt.Errorf("%s does not support zero-interface mode", m.Name)
	}
	same := old.Method == m.Name
	reverse := tc.Reverse || (m.L4() && !tc.DirectL4)
	legacyDirect := tc.LegacyDirectL4()
	if old.LegacyDirectL4() || legacyDirect {
		if !same || !old.LegacyDirectL4() || !legacyDirect || old.Role != tc.Role || (tc.BackupMethod != "" && tc.BackupMethod != old.BackupMethod) {
			return errors.New("Legacy Direct L4 is restore-only; create a separate Reverse tunnel on both peers")
		}
	} else if !m.Available(reverse) && !(same && old.Reverse == reverse && old.NoInterface == tc.NoInterface) {
		return fmt.Errorf("%s is unavailable in this mode for new tunnels", m.Name)
	}
	if name := strings.TrimSpace(tc.BackupMethod); name != "" {
		bm, ok := catalog.LookupMethod(name)
		if !ok {
			return fmt.Errorf("unknown backup method %q", name)
		}
		unchanged := same && bm.Name == old.BackupMethod && reverse == old.Reverse && tc.NoInterface == old.NoInterface
		if !unchanged && !bm.Available(reverse) {
			return fmt.Errorf("backup method %s is unavailable in this mode", bm.Name)
		}
	}
	return nil
}

// CreateTunnel implements Backend.
func (b *SystemBackend) CreateTunnel(tc catalog.TunnelConfig, start, dryRun bool) (TunnelPlanResult, error) {
	if dryRun {
		st, err := b.loadStoreReadOnly()
		if err != nil {
			return TunnelPlanResult{}, err
		}
		cand := tc
		if err := validateTunnelSelection(cand, catalog.TunnelConfig{}); err != nil {
			return TunnelPlanResult{}, err
		}
		if cand.Name != "" {
			if err := ValidateTunnelName(cand.Name); err != nil {
				return TunnelPlanResult{}, err
			}
			if _, exists := st.Find(cand.Name); exists {
				return TunnelPlanResult{}, fmt.Errorf("a tunnel named %q already exists", cand.Name)
			}
		}
		if err := tunnel.Normalize(&cand, st.Tunnels); err != nil {
			return TunnelPlanResult{}, err
		}
		return TunnelPlanResult{
			DryRun:  true,
			Applied: false,
			Action:  "create",
			Unit:    tunnel.Unit(cand),
			Dev:     tunnel.Dev(cand.Name),
			Tunnel:  RedactTunnel(cand, false),
		}, nil
	}
	st, err := catalog.LoadStore(b.StoreDir)
	if err != nil {
		return TunnelPlanResult{}, err
	}
	if tc.Name != "" {
		if err := ValidateTunnelName(tc.Name); err != nil {
			return TunnelPlanResult{}, err
		}
	}
	if err := tunnel.Create(st, &tc); err != nil {
		return TunnelPlanResult{}, err
	}
	res := TunnelPlanResult{
		DryRun:  false,
		Applied: true,
		Action:  "create",
		Unit:    tunnel.Unit(tc),
		Dev:     tunnel.Dev(tc.Name),
		Tunnel:  RedactTunnel(tc, false),
	}
	if start {
		if err := tunnel.Apply(tc); err != nil {
			if errors.Is(err, tunnel.ErrStreamPeerIdentityRequired) {
				res.Warning = err.Error()
			} else {
				return res, fmt.Errorf("saved tunnel %s, but start failed: %w", tc.Name, err)
			}
		} else {
			res.Started = true
		}
	}
	return res, nil
}

func applyTunnelPatch(base catalog.TunnelConfig, patch TunnelPatch) (catalog.TunnelConfig, []string) {
	cand := base
	var changes []string
	setStr := func(label string, dst *string, src *string) {
		if src != nil && *src != *dst {
			*dst = *src
			changes = append(changes, label)
		}
	}
	setInt := func(label string, dst *int, src *int) {
		if src != nil && *src != *dst {
			*dst = *src
			changes = append(changes, label)
		}
	}
	setBool := func(label string, dst *bool, src *bool) {
		if src != nil && *src != *dst {
			*dst = *src
			changes = append(changes, label)
		}
	}
	setStr("local_ip", &cand.LocalIP, patch.LocalIP)
	setStr("remote_ip", &cand.RemoteIP, patch.RemoteIP)
	setInt("port", &cand.Port, patch.Port)
	setInt("mtu", &cand.MTU, patch.MTU)
	setStr("profile", &cand.Profile, patch.Profile)
	if patch.HasPorts {
		cand.Ports = append([]string(nil), patch.Ports...)
		changes = append(changes, "ports")
	}
	setInt("lanes", &cand.Lanes, patch.Lanes)
	setStr("sni", &cand.SNI, patch.SNI)
	if patch.Token != nil && *patch.Token != "" {
		cand.Token = *patch.Token
		changes = append(changes, "token")
	}
	setBool("stream_tls", &cand.StreamTLS, patch.StreamTLS)
	setStr("stream_pin", &cand.StreamPin, patch.StreamPin)
	setInt("stream_padding", &cand.StreamPadding, patch.StreamPadding)
	setInt("stream_jitter_ms", &cand.StreamJitterMS, patch.StreamJitterMS)
	setStr("stream_edge", &cand.StreamEdge, patch.StreamEdge)
	setBool("quic_obfuscate", &cand.QUICObfuscate, patch.QUICObfuscate)
	setStr("quic_congestion", &cand.QUICCongestion, patch.QUICCongestion)
	setStr("fec_mode", &cand.FECMode, patch.FECMode)
	setBool("send_real_client_ip", &cand.SendRealClientIP, patch.SendRealClientIP)
	setBool("faketcp_handshake", &cand.FakeTCPHandshake, patch.FakeTCPHandshake)
	if patch.FakeTCPRSTGuard != nil {
		v := *patch.FakeTCPRSTGuard
		cand.FakeTCPRSTGuard = &v
		changes = append(changes, "faketcp_rst_guard")
	}
	setStr("backup_method", &cand.BackupMethod, patch.BackupMethod)
	setInt("backup_port", &cand.BackupPort, patch.BackupPort)
	if patch.QuotaGB != nil && *patch.QuotaGB != cand.QuotaGB {
		cand.QuotaGB = *patch.QuotaGB
		changes = append(changes, "quota_gb")
	}
	setInt("rate_mbps", &cand.RateMbps, patch.RateMbps)
	setInt("padding", &cand.Padding, patch.Padding)
	return cand, changes
}

// UpdateTunnel implements Backend.
func (b *SystemBackend) UpdateTunnel(name string, patch TunnelPatch, dryRun bool) (TunnelPlanResult, error) {
	if err := ValidateTunnelName(name); err != nil {
		return TunnelPlanResult{}, err
	}
	if dryRun {
		st, err := b.loadStoreReadOnly()
		if err != nil {
			return TunnelPlanResult{}, err
		}
		old, ok := st.Find(name)
		if !ok {
			return TunnelPlanResult{}, fmt.Errorf("tunnel %q not found", name)
		}
		cand, changes := applyTunnelPatch(old, patch)
		if err := validateTunnelSelection(cand, old); err != nil {
			return TunnelPlanResult{}, err
		}
		var others []catalog.TunnelConfig
		for _, t := range st.Tunnels {
			if t.Name != name {
				others = append(others, t)
			}
		}
		if err := tunnel.Normalize(&cand, others); err != nil {
			return TunnelPlanResult{}, err
		}
		return TunnelPlanResult{
			DryRun:  true,
			Applied: false,
			Action:  "update",
			Unit:    tunnel.Unit(cand),
			Dev:     tunnel.Dev(cand.Name),
			Tunnel:  RedactTunnel(cand, false),
			Changes: changes,
		}, nil
	}
	st, err := catalog.LoadStore(b.StoreDir)
	if err != nil {
		return TunnelPlanResult{}, err
	}
	old, ok := st.Find(name)
	if !ok {
		return TunnelPlanResult{}, fmt.Errorf("tunnel %q not found", name)
	}
	cand, changes := applyTunnelPatch(old, patch)
	if err := tunnel.Save(st, &cand); err != nil {
		return TunnelPlanResult{}, err
	}
	res := TunnelPlanResult{
		DryRun:  false,
		Applied: true,
		Action:  "update",
		Unit:    tunnel.Unit(cand),
		Dev:     tunnel.Dev(cand.Name),
		Tunnel:  RedactTunnel(cand, false),
		Changes: changes,
	}
	if patch.Restart {
		if err := tunnel.Apply(cand); err != nil {
			if errors.Is(err, tunnel.ErrStreamPeerIdentityRequired) {
				res.Warning = err.Error()
			} else {
				return res, fmt.Errorf("updated tunnel %s, but restart failed: %w", cand.Name, err)
			}
		} else {
			res.Started = true
		}
	}
	return res, nil
}

// TunnelAction implements Backend.
func (b *SystemBackend) TunnelAction(name, action string) (TunnelActionResult, error) {
	if err := ValidateTunnelName(name); err != nil {
		return TunnelActionResult{}, err
	}
	st, err := catalog.LoadStore(b.StoreDir)
	if err != nil {
		return TunnelActionResult{}, err
	}
	tc, ok := st.Find(name)
	if !ok {
		return TunnelActionResult{}, fmt.Errorf("tunnel %q not found", name)
	}
	unit := tunnel.Unit(tc)
	var note string
	switch action {
	case "start":
		var overrode bool
		tc, overrode, err = tunnel.StartManual(st, name)
		if overrode {
			note = "manual start enabled quota override"
		}
	case "stop":
		err = tunnel.Stop(tc)
	case "restart":
		err = tunnel.Apply(tc)
	case "enable":
		var out string
		out, err = tunnel.Run("systemctl", "enable", unit)
		if err != nil && out != "" {
			err = fmt.Errorf("systemctl enable %s: %s", unit, out)
		}
	case "disable":
		var out string
		out, err = tunnel.Run("systemctl", "disable", unit)
		if err != nil && out != "" {
			err = fmt.Errorf("systemctl disable %s: %s", unit, out)
		}
	default:
		return TunnelActionResult{}, fmt.Errorf("unsupported action %q (use start, stop, restart, enable, or disable)", action)
	}
	if err != nil {
		return TunnelActionResult{}, err
	}
	return TunnelActionResult{
		Name:    tc.Name,
		Unit:    unit,
		Action:  action,
		Service: b.systemdActiveState(unit),
		Note:    note,
	}, nil
}

// DeleteTunnel implements Backend.
func (b *SystemBackend) DeleteTunnel(name string) error {
	if err := ValidateTunnelName(name); err != nil {
		return err
	}
	st, err := catalog.LoadStore(b.StoreDir)
	if err != nil {
		return err
	}
	return tunnel.Remove(st, name)
}

// ConnectionTest implements Backend.
func (b *SystemBackend) ConnectionTest(ctx context.Context, spec conntest.VerifySpec) conntest.VerifyResult {
	return conntest.VerifyEndpoint(ctx, spec)
}

func runIPJSON(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return stdout.Bytes(), nil
}

// KernelRoutes implements Backend.
func (b *SystemBackend) KernelRoutes(nameFilter string) (KernelRoutesResult, error) {
	res := KernelRoutesResult{
		Interfaces: []KernelInterface{},
		Routes:     []KernelRoute{},
	}
	devFilter := ""
	if nameFilter != "" {
		if err := ValidateTunnelName(nameFilter); err != nil {
			return res, err
		}
		devFilter = tunnel.Dev(nameFilter)
	}
	matchesDev := func(dev string) bool {
		if devFilter != "" {
			return dev == devFilter || strings.HasPrefix(dev, devFilter+".")
		}
		return strings.HasPrefix(dev, "ct-")
	}

	linkRaw, err := runIPJSON("-j", "link", "show")
	if err != nil {
		res.Warning = "ip link inspection unavailable: " + err.Error()
		return res, nil
	}
	var links []struct {
		IfName    string   `json:"ifname"`
		OperState string   `json:"operstate"`
		MTU       int      `json:"mtu"`
		Flags     []string `json:"flags"`
		TxQLen    int      `json:"txqlen"`
		LinkInfo  struct {
			InfoKind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if err := json.Unmarshal(linkRaw, &links); err != nil {
		res.Warning = "failed to parse ip link JSON"
		return res, nil
	}
	for _, l := range links {
		if !matchesDev(l.IfName) {
			continue
		}
		ki := KernelInterface{
			Name:       l.IfName,
			OperState:  l.OperState,
			MTU:        l.MTU,
			Flags:      l.Flags,
			Kind:       l.LinkInfo.InfoKind,
			TxQueueLen: l.TxQLen,
		}
		res.Interfaces = append(res.Interfaces, ki)
		res.Summary.InterfaceCount++
		if strings.EqualFold(l.OperState, "UP") || containsString(l.Flags, "UP") {
			res.Summary.UpInterfaces++
		}
	}

	for _, fam := range []struct {
		flag  string
		label string
	}{
		{"-4", "ipv4"},
		{"-6", "ipv6"},
	} {
		raw, err := runIPJSON("-j", fam.flag, "route", "show")
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var routes []struct {
			Dst      string `json:"dst"`
			Dev      string `json:"dev"`
			Protocol string `json:"protocol"`
			PrefSrc  string `json:"prefsrc"`
			Metric   int    `json:"metric"`
			Nexthops []struct {
				Dev     string `json:"dev"`
				Gateway string `json:"gateway"`
				Weight  int    `json:"weight"`
			} `json:"nexthops"`
		}
		if json.Unmarshal(raw, &routes) != nil {
			continue
		}
		for _, r := range routes {
			hit := matchesDev(r.Dev)
			var hops []KernelNexthop
			for _, nh := range r.Nexthops {
				if matchesDev(nh.Dev) {
					hit = true
				}
				hops = append(hops, KernelNexthop{Dev: nh.Dev, Gateway: nh.Gateway, Weight: nh.Weight})
			}
			if !hit {
				continue
			}
			protoKind := classifyRouteProto(r.Protocol)
			switch protoKind {
			case "static":
				res.Summary.StaticRoutes++
			case "legacy_77":
				res.Summary.LegacyProto77Routes++
				res.Summary.HasLegacyProto77 = true
			default:
				res.Summary.OtherRoutes++
			}
			res.Routes = append(res.Routes, KernelRoute{
				Family:    fam.label,
				Dst:       r.Dst,
				Dev:       r.Dev,
				Protocol:  r.Protocol,
				ProtoKind: protoKind,
				Src:       r.PrefSrc,
				Metric:    r.Metric,
				Nexthops:  hops,
			})
		}
	}
	return res, nil
}

func classifyRouteProto(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "static":
		return "static"
	case "77":
		return "legacy_77"
	default:
		return "other"
	}
}

func containsString(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}

func (b *SystemBackend) knownSecrets() []string {
	var secrets []string
	if st, err := b.loadStoreReadOnly(); err == nil {
		if st.PanelCode != "" {
			secrets = append(secrets, st.PanelCode)
		}
		for _, tc := range st.Tunnels {
			if tc.Token != "" {
				secrets = append(secrets, tc.Token)
			}
		}
	}
	if pc, err := readPanelConfigReadOnly(b.StoreDir); err == nil && pc.TOTPSecret != "" {
		secrets = append(secrets, pc.TOTPSecret)
	}
	if tg, err := notify.LoadConfig(); err == nil && tg.Token != "" {
		secrets = append(secrets, tg.Token)
	}
	return secrets
}

// ServiceLogs implements Backend.
func (b *SystemBackend) ServiceLogs(unit string, lines int) (ServiceLogsResult, error) {
	if lines <= 0 {
		lines = defaultLogLines
	}
	if lines > maxLogLines {
		lines = maxLogLines
	}
	canonical, err := ValidateUnitName(unit, func(name string) (string, error) {
		st, err := b.loadStoreReadOnly()
		if err != nil {
			return "", err
		}
		tc, ok := st.Find(name)
		if !ok {
			return "", fmt.Errorf("tunnel %q not found", name)
		}
		return tunnel.Unit(tc), nil
	})
	if err != nil {
		return ServiceLogsResult{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "-u", canonical, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	out, _ := cmd.CombinedOutput()
	secrets := b.knownSecrets()
	text := strings.TrimRight(string(out), "\n")
	rawLines := []string{}
	if text != "" && text != "-- No entries --" {
		rawLines = strings.Split(text, "\n")
		if len(rawLines) > maxLogLines {
			rawLines = rawLines[len(rawLines)-maxLogLines:]
		}
	}
	clean := make([]string, len(rawLines))
	for i, line := range rawLines {
		clean[i] = RedactText(line, secrets...)
	}
	return ServiceLogsResult{
		Unit:     canonical,
		LinesReq: lines,
		Lines:    clean,
		Redacted: true,
	}, nil
}

func readPanelConfigReadOnly(dir string) (webpanel.PanelConfig, error) {
	var c webpanel.PanelConfig
	b, err := os.ReadFile(filepath.Join(dir, "panel.json"))
	if err != nil {
		return c, err
	}
	if len(b) > 8192 {
		return c, errors.New("panel configuration is too large")
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("invalid panel.json: %w", err)
	}
	return c, nil
}

func writePanelConfigAtomic(dir string, c webpanel.PanelConfig) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".panel-mcp-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return atomicfile.Replace(tmp, filepath.Join(dir, "panel.json"))
}

// PanelStatus implements Backend.
func (b *SystemBackend) PanelStatus() (PanelStatusResult, error) {
	st, err := b.loadStoreReadOnly()
	if err != nil {
		return PanelStatusResult{}, err
	}
	res := PanelStatusResult{
		Service: b.systemdActiveState("ctunnel-panel.service"),
		Port:    st.PanelPort,
	}
	pc, err := readPanelConfigReadOnly(b.StoreDir)
	if errors.Is(err, os.ErrNotExist) {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	safe := pc.SafeView()
	res.Initialized = true
	res.BasePath = safe.BasePath
	res.Domain = safe.Domain
	res.TLSEnabled = safe.CertFile != "" && safe.KeyFile != ""
	res.TOTPEnabled = safe.TOTPEnabled
	res.AllowedIPs = safe.AllowedIPs
	res.SessionMinutes = safe.SessionMinutes
	if tg, err := notify.LoadConfig(); err == nil {
		if u, _ := notify.ResolvePanelURL(b.StoreDir, tg); u != "" {
			res.PanelURL = u
		}
	}
	return res, nil
}

// PanelConfigure implements Backend.
func (b *SystemBackend) PanelConfigure(patch PanelConfigPatch) (PanelStatusResult, error) {
	var notes []string
	if patch.Theme != nil && *patch.Theme != "" {
		notes = append(notes, "theme is stored client-side in browser localStorage by the Web Panel UI")
	}
	if patch.Lang != nil && *patch.Lang != "" {
		notes = append(notes, "panel UI language is stored client-side in browser localStorage; use ctunnel_telegram_bot to set bot language")
	}
	if patch.Port != nil {
		if err := ValidatePort(*patch.Port); err != nil {
			return PanelStatusResult{}, err
		}
		st, err := catalog.LoadStore(b.StoreDir)
		if err != nil {
			return PanelStatusResult{}, err
		}
		st.PanelPort = *patch.Port
		if err := st.Save(); err != nil {
			return PanelStatusResult{}, err
		}
		notes = append(notes, "restart ctunnel-panel.service to bind the updated port")
	}
	if patch.BasePath != nil || patch.Domain != nil || patch.AllowedIPs != nil || patch.SessionMinutes != nil {
		pc, err := webpanel.LoadConfig(b.StoreDir)
		if err != nil {
			return PanelStatusResult{}, err
		}
		if patch.BasePath != nil {
			bp := strings.TrimSpace(*patch.BasePath)
			if err := ValidatePanelBasePath(bp); err != nil {
				return PanelStatusResult{}, err
			}
			pc.BasePath = bp
		}
		if patch.Domain != nil {
			dom := strings.ToLower(strings.TrimSpace(*patch.Domain))
			if err := ValidateDomain(dom); err != nil {
				return PanelStatusResult{}, err
			}
			pc.Domain = dom
		}
		if patch.AllowedIPs != nil {
			norm, err := ValidateAllowedIPs(*patch.AllowedIPs)
			if err != nil {
				return PanelStatusResult{}, err
			}
			pc.AllowedIPs = norm
		}
		if patch.SessionMinutes != nil {
			m := *patch.SessionMinutes
			if m != 0 && (m < 5 || m > 43200) {
				return PanelStatusResult{}, errors.New("session_minutes must be 0 or 5..43200")
			}
			pc.SessionMinutes = m
		}
		if err := writePanelConfigAtomic(b.StoreDir, pc); err != nil {
			return PanelStatusResult{}, err
		}
	}
	res, err := b.PanelStatus()
	res.Notes = notes
	return res, err
}

// PanelServiceAction implements Backend.
func (b *SystemBackend) PanelServiceAction(action string) (string, error) {
	switch action {
	case "start", "stop", "restart":
		out, err := tunnel.Run("systemctl", action, "ctunnel-panel.service")
		if err != nil {
			if out == "" {
				out = err.Error()
			}
			return "", fmt.Errorf("systemctl %s ctunnel-panel.service: %s", action, out)
		}
		return b.systemdActiveState("ctunnel-panel.service"), nil
	default:
		return "", fmt.Errorf("unsupported panel action %q", action)
	}
}

// PanelTempLink implements Backend.
func (b *SystemBackend) PanelTempLink(ttl time.Duration) (TempLinkResult, error) {
	if ttl <= 0 || ttl > notify.DefaultPanelTokenTTL {
		ttl = notify.DefaultPanelTokenTTL
	}
	tg, err := notify.LoadConfig()
	if err != nil {
		return TempLinkResult{}, err
	}
	admins := tg.AdminIDs()
	if tg.Token == "" || len(admins) == 0 {
		return TempLinkResult{}, errors.New("temporary login links require Telegram bot token and at least one numeric admin ID")
	}
	baseURL, _ := notify.ResolvePanelURL(b.StoreDir, tg)
	if baseURL == "" {
		return TempLinkResult{}, errors.New("unable to resolve Web Panel URL; configure panel domain/base_path or mini_app_url first")
	}
	now := time.Now().UTC()
	tok := notify.SignPanelLoginToken(tg.Token, admins[0], now, ttl)
	if tok == "" {
		return TempLinkResult{}, errors.New("failed to sign temporary login token")
	}
	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	return TempLinkResult{
		URL:       baseURL + sep + "tg_token=" + tok,
		ExpiresAt: now.Add(ttl),
		TTLSec:    int(ttl.Seconds()),
		AdminID:   admins[0],
	}, nil
}

// TelegramStatus implements Backend.
func (b *SystemBackend) TelegramStatus() (TelegramStatusResult, error) {
	c, err := notify.LoadConfig()
	if err != nil {
		return TelegramStatusResult{}, err
	}
	admins := c.AdminIDs()
	if admins == nil {
		admins = []int64{}
	}
	resolved, _ := notify.ResolvePanelURL(b.StoreDir, c)
	return TelegramStatusResult{
		Configured:         c.Configured(),
		TokenMasked:        c.MaskedToken(),
		ChatID:             c.ChatID,
		Admins:             admins,
		MiniAppURL:         c.MiniAppURL,
		ResolvedMiniAppURL: resolved,
		AutoBackupHours:    c.AutoBackupHours,
		Down:               c.Down,
		Failover:           c.Failover,
		Restart:            c.Restart,
		Daily:              c.Daily,
		DailyAt:            c.DailyAt,
		Lang:               c.Lang,
		AgentService:       b.systemdActiveState("ctunnel-agent.service"),
		BotStatus:          notify.ReadStatus(),
	}, nil
}

// TelegramConfigure implements Backend.
func (b *SystemBackend) TelegramConfigure(patch TelegramConfigPatch) (TelegramStatusResult, error) {
	c, err := notify.LoadConfig()
	if err != nil {
		return TelegramStatusResult{}, err
	}
	if patch.Remove {
		c.Token, c.ChatID, c.Admins, c.MiniAppURL, c.AutoBackupHours = "", "", nil, "", 0
	} else {
		if patch.Token != nil && strings.TrimSpace(*patch.Token) != "" {
			c.Token = strings.TrimSpace(*patch.Token)
		}
		if patch.ChatID != nil {
			c.ChatID = strings.TrimSpace(*patch.ChatID)
		}
		if patch.HasAdmins {
			c.Admins = append([]int64(nil), patch.Admins...)
		}
		if patch.MiniAppURL != nil {
			c.MiniAppURL = strings.TrimSpace(*patch.MiniAppURL)
		}
		if patch.AutoBackupHours != nil {
			c.AutoBackupHours = *patch.AutoBackupHours
		}
		if patch.Down != nil {
			c.Down = *patch.Down
		}
		if patch.Failover != nil {
			c.Failover = *patch.Failover
		}
		if patch.Restart != nil {
			c.Restart = *patch.Restart
		}
		if patch.Daily != nil {
			c.Daily = *patch.Daily
		}
		if patch.DailyAt != nil {
			c.DailyAt = strings.TrimSpace(*patch.DailyAt)
		}
		if patch.Lang != nil && strings.TrimSpace(*patch.Lang) != "" {
			c.Lang = strings.TrimSpace(*patch.Lang)
		}
	}
	if err := notify.SaveConfig(c); err != nil {
		return TelegramStatusResult{}, errors.New(RedactText(err.Error(), c.Token))
	}
	return b.TelegramStatus()
}

// TelegramRestart implements Backend.
func (b *SystemBackend) TelegramRestart() (string, error) {
	out, err := tunnel.Run("systemctl", "restart", "ctunnel-agent.service")
	if err != nil {
		if out == "" {
			out = err.Error()
		}
		return "", fmt.Errorf("systemctl restart ctunnel-agent.service: %s", out)
	}
	return b.systemdActiveState("ctunnel-agent.service"), nil
}

// TelegramHealthCheck implements Backend.
func (b *SystemBackend) TelegramHealthCheck(ctx context.Context, sendTest bool) (TelegramHealthResult, error) {
	c, err := notify.LoadConfig()
	if err != nil {
		return TelegramHealthResult{}, err
	}
	res := TelegramHealthResult{
		Configured:   c.Configured(),
		AgentService: b.systemdActiveState("ctunnel-agent.service"),
		BotStatus:    notify.ReadStatus(),
	}
	if !c.Configured() {
		res.Error = "telegram bot is not configured (token and chat_id/admin required)"
		return res, nil
	}
	if sendTest {
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := notify.SendTest(tctx, b.StoreDir); err != nil {
			res.Error = RedactText(err.Error(), c.Token)
			return res, nil
		}
		res.BotReachable = true
		res.TestSent = true
		return res, nil
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.telegram.org/bot"+c.Token+"/getMe", nil)
	if err != nil {
		res.Error = "failed to construct health check request"
		return res, nil
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = RedactText(err.Error(), c.Token)
		return res, nil
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	var payload struct {
		OK     bool `json:"ok"`
		Result struct {
			Username string `json:"username"`
		} `json:"result"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&payload); err != nil {
		res.Error = "invalid response from Telegram API"
		return res, nil
	}
	if !payload.OK {
		res.Error = RedactText(payload.Description, c.Token)
		return res, nil
	}
	res.BotReachable = true
	res.BotUsername = payload.Result.Username
	return res, nil
}

// ExportBackup implements Backend.
func (b *SystemBackend) ExportBackup(outputPath string, allowCheckpoint bool) (BackupExportResult, error) {
	if outputPath != "" {
		if err := ValidateSafePath(outputPath); err != nil {
			return BackupExportResult{}, err
		}
	}
	var (
		raw []byte
		bf  tunnel.BackupFile
		err error
	)
	if allowCheckpoint {
		raw, bf, err = tunnel.CreateBackup(b.StoreDir)
		if err != nil {
			return BackupExportResult{}, err
		}
	} else {
		st, loadErr := b.loadStoreReadOnly()
		if loadErr != nil {
			return BackupExportResult{}, loadErr
		}
		tunnels := st.Tunnels
		if tunnels == nil {
			tunnels = []catalog.TunnelConfig{}
		}
		traffic := make(map[string]tunnel.TrafficEntry, len(tunnels))
		var sumRx, sumTx uint64
		for _, tc := range tunnels {
			rx, tx := tunnel.TrafficTotal(tc.Name)
			traffic[tc.Name] = tunnel.TrafficEntry{RxBytes: rx, TxBytes: tx}
			sumRx += rx
			sumTx += tx
		}
		bf = tunnel.BackupFile{
			Format:   tunnel.BackupFormatV2,
			Version:  version.Version,
			Created:  time.Now().UTC(),
			Tunnels:  tunnels,
			Traffic:  traffic,
			Archived: tunnel.TrafficEntry{RxBytes: st.ArchivedRx, TxBytes: st.ArchivedTx},
			Total:    tunnel.TrafficEntry{RxBytes: sumRx + st.ArchivedRx, TxBytes: sumTx + st.ArchivedTx},
		}
		raw, err = json.MarshalIndent(bf, "", "  ")
		if err != nil {
			return BackupExportResult{}, err
		}
		raw = append(raw, '\n')
	}
	sum := sha256.Sum256(raw)
	summaries := make([]BackupTunnelSummary, 0, len(bf.Tunnels))
	for _, tc := range bf.Tunnels {
		tr := bf.Traffic[tc.Name]
		summaries = append(summaries, BackupTunnelSummary{
			Name:         tc.Name,
			Role:         tc.Role,
			Method:       tc.Method,
			Reverse:      tc.Reverse,
			TokenPreview: TokenPreview(tc.Token),
			RxBytes:      tr.RxBytes,
			TxBytes:      tr.TxBytes,
		})
	}
	res := BackupExportResult{
		Format:      bf.Format,
		Version:     bf.Version,
		Created:     bf.Created,
		TunnelCount: len(bf.Tunnels),
		Tunnels:     summaries,
		ArchivedRx:  bf.Archived.RxBytes,
		ArchivedTx:  bf.Archived.TxBytes,
		TotalRx:     bf.Total.RxBytes,
		TotalTx:     bf.Total.TxBytes,
		SizeBytes:   len(raw),
		SHA256:      hex.EncodeToString(sum[:]),
	}
	if outputPath != "" {
		if strings.HasSuffix(outputPath, "/") {
			return BackupExportResult{}, errors.New("output_path must be a file path, not a directory")
		}
		if fi, err := os.Stat(outputPath); err == nil && fi.IsDir() {
			return BackupExportResult{}, errors.New("output_path must be a file path, not a directory")
		}
		dir := filepath.Dir(outputPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return BackupExportResult{}, err
		}
		f, err := os.CreateTemp(dir, ".ctunnel-backup-*.tmp")
		if err != nil {
			return BackupExportResult{}, err
		}
		tmp := f.Name()
		defer os.Remove(tmp)
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return BackupExportResult{}, err
		}
		if _, err := f.Write(raw); err != nil {
			_ = f.Close()
			return BackupExportResult{}, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return BackupExportResult{}, err
		}
		if err := f.Close(); err != nil {
			return BackupExportResult{}, err
		}
		if err := atomicfile.Replace(tmp, outputPath); err != nil {
			return BackupExportResult{}, err
		}
		res.WrittenPath = outputPath
	}
	return res, nil
}

// RestoreBackup implements Backend.
func (b *SystemBackend) RestoreBackup(data []byte, overwrite, dryRun bool) (BackupRestoreResult, error) {
	bf, err := tunnel.ParseBackup(data)
	if err != nil {
		return BackupRestoreResult{}, err
	}
	if dryRun {
		st, err := b.loadStoreReadOnly()
		if err != nil {
			return BackupRestoreResult{}, err
		}
		res := BackupRestoreResult{
			DryRun:        true,
			Applied:       false,
			Format:        bf.Format,
			BackupVersion: bf.Version,
			Created:       []string{},
			Overwritten:   []string{},
			Skipped:       []string{},
			Failed:        []string{},
		}
		for _, tc := range bf.Tunnels {
			cleanName := tunnel.SanitizeName(tc.Name)
			old, exists := st.Find(cleanName)
			if exists && !overwrite {
				res.Skipped = append(res.Skipped, tc.Name)
				continue
			}
			if exists && old.StreamTLS && !tc.StreamTLS {
				res.Failed = append(res.Failed, tc.Name+": cannot downgrade protected stream TLS")
				continue
			}
			if err := tunnel.Normalize(&tc, nil); err != nil {
				res.Failed = append(res.Failed, tc.Name+": "+err.Error())
				continue
			}
			if exists {
				res.Overwritten = append(res.Overwritten, tc.Name)
			} else {
				res.Created = append(res.Created, tc.Name)
			}
			if tr, ok := bf.Traffic[tc.Name]; ok {
				res.RestoredRx += tr.RxBytes
				res.RestoredTx += tr.TxBytes
				res.TrafficEntries++
			}
			if tc.LegacyDirectL4() {
				res.Warnings = append(res.Warnings, tc.Name+": Legacy Direct L4 entry")
			}
		}
		res.TotalCumRx = max(st.ArchivedRx, bf.Archived.RxBytes) + res.RestoredRx
		res.TotalCumTx = max(st.ArchivedTx, bf.Archived.TxBytes) + res.RestoredTx
		return res, nil
	}
	rr, err := tunnel.RestoreBackup(b.StoreDir, data, overwrite)
	if err != nil {
		return BackupRestoreResult{}, err
	}
	return BackupRestoreResult{
		DryRun:         false,
		Applied:        true,
		Format:         bf.Format,
		BackupVersion:  rr.BackupVersion,
		Created:        nonNilSlice(rr.Created),
		Overwritten:    nonNilSlice(rr.Overwritten),
		Skipped:        nonNilSlice(rr.Skipped),
		Failed:         nonNilSlice(rr.Failed),
		Warnings:       rr.Warnings,
		RestoredRx:     rr.RestoredRx,
		RestoredTx:     rr.RestoredTx,
		TotalCumRx:     rr.TotalCumRx,
		TotalCumTx:     rr.TotalCumTx,
		TrafficEntries: rr.TrafficEntries,
	}, nil
}

func nonNilSlice(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

// CheckUpdate implements Backend.
func (b *SystemBackend) CheckUpdate(ctx context.Context) (UpdateCheckResult, error) {
	st, err := b.loadStoreReadOnly()
	if err != nil {
		return UpdateCheckResult{}, err
	}
	repo := strings.TrimSpace(st.GitHubRepo)
	slug := strings.TrimSuffix(strings.TrimPrefix(repo, "https://github.com/"), "/")
	if slug == "" {
		slug = "CIAUB/C-Tunnel"
	}
	if err := ValidateRepoSlug(slug); err != nil {
		return UpdateCheckResult{}, err
	}
	out := UpdateCheckResult{
		Current:   version.Version,
		Latest:    version.Version,
		Repo:      slug,
		CheckedAt: time.Now().UTC(),
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" {
				return errors.New("refusing non-HTTPS or excessive redirect")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+slug+"/releases/latest", nil)
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	req.Header.Set("User-Agent", "ctunnel-mcp")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		out.Error = fmt.Sprintf("release API status %d", resp.StatusCode)
		return out, nil
	}
	var release struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, updateHTTPMaxLen)).Decode(&release); err != nil {
		out.Error = "invalid release API JSON"
		return out, nil
	}
	out.Latest = strings.TrimSpace(release.TagName)
	if strings.HasPrefix(release.HTMLURL, "https://github.com/") {
		out.URL = release.HTMLURL
	}
	out.UpdateAvailable = isNewerSemver(out.Latest, out.Current)
	return out, nil
}

func parseSemver(s string) ([3]int, bool) {
	var out [3]int
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	base := strings.SplitN(s, "-", 2)[0]
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func isNewerSemver(latest, current string) bool {
	l, okL := parseSemver(latest)
	c, okC := parseSemver(current)
	if !okL || !okC {
		return false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}
