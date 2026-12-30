package fleetupdate

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/version"
)

const (
	// MaxPreflightConcurrency bounds parallel preflight RPCs across peers.
	MaxPreflightConcurrency = 4
	// MaxConcurrentStreams bounds simultaneous bundle streams from hub to peers.
	MaxConcurrentStreams = 2

	defaultDialTimeout      = 5 * time.Second
	defaultPreflightTimeout = 6 * time.Second
)

// ErrJobRunning is returned when a fleet update job is already executing.
var ErrJobRunning = errors.New("a fleet update job is already running")

// PeerInfo combines tunnel discovery metadata with live preflight results.
type PeerInfo struct {
	Name          string `json:"name"`
	Role          string `json:"role"`
	Method        string `json:"method"`
	Host          string `json:"host,omitempty"`
	Transport     string `json:"transport"` // "tunnel_ip", "l4_socket", or "unavailable"
	Version       string `json:"version,omitempty"`
	Arch          string `json:"arch,omitempty"`
	OS            string `json:"os,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	FreeDiskBytes uint64 `json:"free_disk_bytes,omitempty"`
	Reachable     bool   `json:"reachable"`
	Allowed       bool   `json:"allowed"`
	Reason        string `json:"reason,omitempty"`
}

// SelfInfo describes the local Hub server.
type SelfInfo struct {
	Hostname            string `json:"hostname"`
	Version             string `json:"version"`
	Arch                string `json:"arch"`
	FleetUpdateDisabled bool   `json:"fleet_update_disabled"`
}

// PeersSnapshot is returned by GET /api/fleet-update/peers and the CLI peer listing.
type PeersSnapshot struct {
	Self  SelfInfo   `json:"self"`
	Peers []PeerInfo `json:"peers"`
}

// PeerResult tracks live progress for one peer (or the hub itself) inside a job.
type PeerResult struct {
	Name       string `json:"name"`
	Role       string `json:"role,omitempty"`
	Method     string `json:"method,omitempty"`
	Host       string `json:"host,omitempty"`
	Arch       string `json:"arch,omitempty"`
	OldVersion string `json:"old_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`
	Stage      string `json:"stage"`
	Percent    int    `json:"percent"`
	BytesSent  int64  `json:"bytes_sent,omitempty"`
	TotalBytes int64  `json:"total_bytes,omitempty"`
	Error      string `json:"error,omitempty"`
}

// JobStatus is the JSON snapshot returned by GET /api/fleet-update/status.
type JobStatus struct {
	ID          string       `json:"id"`
	Running     bool         `json:"running"`
	State       string       `json:"state"` // "idle", "running", "completed", "failed", "cancelled"
	Mode        string       `json:"mode,omitempty"`
	Delivery    string       `json:"delivery,omitempty"`
	Version     string       `json:"version,omitempty"`
	IncludeSelf bool         `json:"include_self"`
	StartedAt   time.Time    `json:"started_at,omitempty"`
	FinishedAt  time.Time    `json:"finished_at,omitempty"`
	Error       string       `json:"error,omitempty"`
	Peers       []PeerResult `json:"peers"`
	Self        *PeerResult  `json:"self,omitempty"`
}

// UploadedBundle identifies a .tar.gz file streamed to disk for upload mode.
type UploadedBundle struct {
	Path   string
	SHA256 string
	Size   int64
}

// StartRequest defines the parameters for a single fleet update job.
type StartRequest struct {
	Mode        string           // "github" or "upload"
	Version     string           // "latest" or vX.Y.Z (github mode)
	Delivery    string           // "relay" (default) or "peer_direct"
	PeerNames   []string         // empty means all discovered peers
	IncludeSelf bool             // apply hub last after all remote peers finish
	Uploads     []UploadedBundle // upload mode files on disk
	JobTempDir  string           // owned & removed by Manager on completion/error/cancel
}

// Manager orchestrates discovery, preflight, single-flight execution, and hub-last updates.
type Manager struct {
	StoreDir    string
	StagingRoot string
	SelfVersion string
	SelfArch    string
	SelfUnit    string
	L4Dir       string
	Fetcher     *Fetcher
	Applier     *Applier
	DialPeer    func(ctx context.Context, tc catalog.TunnelConfig) (net.Conn, error)
	Now         func() time.Time

	mu     sync.Mutex
	active *activeJob
	last   JobStatus
}

type activeJob struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// NewManager constructs a Hub fleet update manager.
func NewManager(storeDir string) *Manager {
	return &Manager{
		StoreDir:    storeDir,
		StagingRoot: DefaultStagingRoot,
		SelfVersion: version.Version,
		SelfArch:    NormalizeArch(runtime.GOARCH),
		SelfUnit:    "ctunnel-panel.service",
		L4Dir:       tunnel.L4Dir,
		Fetcher:     NewFetcher(storeDir),
		Applier:     NewApplier(),
		Now:         time.Now,
		last:        JobStatus{State: "idle", Peers: []PeerResult{}},
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) selfArch() string {
	if m.SelfArch != "" {
		return NormalizeArch(m.SelfArch)
	}
	return NormalizeArch(runtime.GOARCH)
}

func (m *Manager) selfVersion() string {
	if m.SelfVersion != "" {
		return m.SelfVersion
	}
	return version.Version
}

func (m *Manager) stagingRoot() string {
	if m.StagingRoot != "" {
		return m.StagingRoot
	}
	return DefaultStagingRoot
}

func (m *Manager) selfUnit() string {
	if m.SelfUnit != "" {
		return m.SelfUnit
	}
	return "ctunnel-panel.service"
}

func (m *Manager) fetcher() *Fetcher {
	if m.Fetcher != nil {
		return m.Fetcher
	}
	return NewFetcher(m.StoreDir)
}

func (m *Manager) applier() *Applier {
	if m.Applier != nil {
		return m.Applier
	}
	return NewApplier()
}

func (m *Manager) l4Dir() string {
	if m.L4Dir != "" {
		return m.L4Dir
	}
	return tunnel.L4Dir
}

func (m *Manager) transportFor(tc catalog.TunnelConfig) (transport, host string) {
	if tc.InterfaceLess() {
		if tc.Role == "iran" {
			return "l4_socket", "127.0.0.1"
		}
		return "unavailable", ""
	}
	ip := net.ParseIP(strings.TrimSpace(tc.TunRemote4))
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return "unavailable", ""
	}
	return "tunnel_ip", ip.String()
}

func (m *Manager) dialPeer(ctx context.Context, tc catalog.TunnelConfig) (net.Conn, error) {
	if m.DialPeer != nil {
		return m.DialPeer(ctx, tc)
	}
	return m.dialPeerDefault(ctx, tc)
}

func (m *Manager) dialPeerDefault(ctx context.Context, tc catalog.TunnelConfig) (net.Conn, error) {
	d := net.Dialer{Timeout: defaultDialTimeout}
	if tc.InterfaceLess() {
		if tc.Role != "iran" {
			return nil, errors.New("peer is not directly dialable over this reverse L4 tunnel role")
		}
		sock := filepath.Join(m.l4Dir(), "ct-"+tc.Name, "tg.sock")
		conn, err := d.DialContext(ctx, "unix", sock)
		if err != nil {
			return nil, err
		}
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(FleetPort))
		_ = conn.SetWriteDeadline(time.Now().Add(defaultDialTimeout))
		if err := writeAll(conn, hdr[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetWriteDeadline(time.Time{})
		return conn, nil
	}
	ip := net.ParseIP(strings.TrimSpace(tc.TunRemote4))
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, errors.New("tunnel has no valid TunRemote4 address")
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(FleetPort)))
}

// DiscoverPeers returns all tunnels in store with a non-empty Token.
func DiscoverPeers(st *catalog.Store) []catalog.TunnelConfig {
	if st == nil {
		return nil
	}
	var out []catalog.TunnelConfig
	for _, tc := range st.Tunnels {
		if strings.TrimSpace(tc.Token) == "" {
			continue
		}
		out = append(out, tc)
	}
	return out
}

// Peers queries all paired tunnel peers with bounded parallel preflight RPCs.
func (m *Manager) Peers(ctx context.Context) (PeersSnapshot, error) {
	st, err := catalog.LoadStore(m.StoreDir)
	if err != nil {
		return PeersSnapshot{}, err
	}
	host, _ := os.Hostname()
	snap := PeersSnapshot{
		Self: SelfInfo{
			Hostname:            host,
			Version:             m.selfVersion(),
			Arch:                m.selfArch(),
			FleetUpdateDisabled: st.FleetUpdateDisabled,
		},
		Peers: make([]PeerInfo, 0),
	}
	tunnels := DiscoverPeers(st)
	if len(tunnels) == 0 {
		return snap, nil
	}
	results := make([]PeerInfo, len(tunnels))
	sem := make(chan struct{}, MaxPreflightConcurrency)
	var wg sync.WaitGroup
	for i, tc := range tunnels {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = m.preflightOne(ctx, tc)
		})
	}
	wg.Wait()
	snap.Peers = results
	return snap, nil
}

func (m *Manager) preflightOne(parent context.Context, tc catalog.TunnelConfig) PeerInfo {
	transport, host := m.transportFor(tc)
	info := PeerInfo{
		Name:      tc.Name,
		Role:      tc.Role,
		Method:    tc.Method,
		Host:      host,
		Transport: transport,
	}
	if transport == "unavailable" && m.DialPeer == nil {
		info.Reason = "peer is not reachable over this tunnel"
		return info
	}
	ctx, cancel := context.WithTimeout(parent, defaultPreflightTimeout)
	defer cancel()

	conn, err := m.dialPeer(ctx, tc)
	if err != nil {
		info.Reason = err.Error()
		return info
	}
	defer conn.Close()

	sc, err := clientHandshake(ctx, conn, tc.Token, m.now)
	if err != nil {
		info.Reason = err.Error()
		return info
	}
	stop := context.AfterFunc(ctx, func() { _ = sc.Close() })
	defer stop()

	if err := sc.writeJSON(Request{Op: OpPreflight}, frameIOTimeout); err != nil {
		info.Reason = err.Error()
		return info
	}
	var resp PreflightResponse
	if err := sc.readJSON(&resp, frameIOTimeout); err != nil {
		info.Reason = err.Error()
		return info
	}
	info.Reachable = true
	info.Version = resp.Version
	info.Arch = NormalizeArch(resp.Arch)
	info.OS = resp.OS
	info.Hostname = resp.Hostname
	info.FreeDiskBytes = resp.FreeDiskBytes
	info.Allowed = resp.Allowed
	info.Reason = resp.Reason
	return info
}

// Status returns a deep copy of the current or most recent job status.
func (m *Manager) Status() JobStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.last
	cp.Peers = append([]PeerResult(nil), m.last.Peers...)
	if m.last.Self != nil {
		s := *m.last.Self
		cp.Self = &s
	}
	return cp
}

// Cancel requests cancellation of the active fleet update job, if any.
func (m *Manager) Cancel() bool {
	m.mu.Lock()
	act := m.active
	m.mu.Unlock()
	if act == nil {
		return false
	}
	act.cancel()
	return true
}

// Wait blocks until the currently active job finishes (or returns immediately if idle).
func (m *Manager) Wait() {
	m.mu.Lock()
	act := m.active
	m.mu.Unlock()
	if act != nil {
		<-act.done
	}
}

func (m *Manager) updatePeer(idx int, fn func(p *PeerResult)) {
	m.mu.Lock()
	if idx >= 0 && idx < len(m.last.Peers) {
		fn(&m.last.Peers[idx])
	}
	m.mu.Unlock()
}

func (m *Manager) updateSelf(fn func(s *PeerResult)) {
	m.mu.Lock()
	if m.last.Self != nil {
		fn(m.last.Self)
	}
	m.mu.Unlock()
}

// Start validates req and launches a single-flight fleet update job.
// If req.JobTempDir is non-empty, Manager assumes ownership and deletes it on exit
// (except when Start returns an error synchronously).
func (m *Manager) Start(parent context.Context, req StartRequest) (JobStatus, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "github" && mode != "upload" {
		return JobStatus{}, fmt.Errorf("invalid mode %q (expected github or upload)", req.Mode)
	}
	delivery := strings.ToLower(strings.TrimSpace(req.Delivery))
	if delivery == "" {
		delivery = "relay"
	}
	if mode == "github" && delivery != "relay" && delivery != "peer_direct" {
		return JobStatus{}, fmt.Errorf("invalid delivery %q (expected relay or peer_direct)", req.Delivery)
	}
	tag := ""
	if mode == "github" {
		var err error
		tag, err = ValidateReleaseTag(req.Version)
		if err != nil {
			return JobStatus{}, err
		}
	} else {
		delivery = "relay"
		if len(req.Uploads) == 0 {
			return JobStatus{}, errors.New("at least one .tar.gz release bundle is required")
		}
	}

	st, err := catalog.LoadStore(m.StoreDir)
	if err != nil {
		return JobStatus{}, err
	}
	allPeers := DiscoverPeers(st)
	selected := selectPeers(allPeers, req.PeerNames)
	if len(selected) == 0 && !req.IncludeSelf {
		return JobStatus{}, errors.New("select at least one peer or include the hub")
	}

	m.mu.Lock()
	if m.active != nil {
		m.mu.Unlock()
		return JobStatus{}, ErrJobRunning
	}

	jobID := randomJobID()
	jobDir := req.JobTempDir
	if jobDir == "" {
		jobDir = filepath.Join(m.stagingRoot(), "hub-"+jobID)
		if err := os.MkdirAll(jobDir, 0o700); err != nil {
			m.mu.Unlock()
			return JobStatus{}, err
		}
		_ = os.Chmod(jobDir, 0o700)
	}

	peerResults := make([]PeerResult, len(selected))
	for i, tc := range selected {
		_, host := m.transportFor(tc)
		peerResults[i] = PeerResult{
			Name:   tc.Name,
			Role:   tc.Role,
			Method: tc.Method,
			Host:   host,
			Stage:  "queued",
		}
	}
	var selfRes *PeerResult
	if req.IncludeSelf {
		host, _ := os.Hostname()
		selfRes = &PeerResult{
			Name:       "self",
			Host:       host,
			Arch:       m.selfArch(),
			OldVersion: m.selfVersion(),
			Stage:      "queued",
		}
	}

	jobCtx, cancel := context.WithCancel(parent)
	act := &activeJob{cancel: cancel, done: make(chan struct{})}
	m.active = act
	m.last = JobStatus{
		ID:          jobID,
		Running:     true,
		State:       "running",
		Mode:        mode,
		Delivery:    delivery,
		Version:     tag,
		IncludeSelf: req.IncludeSelf,
		StartedAt:   m.now(),
		Peers:       peerResults,
		Self:        selfRes,
	}
	initial := m.last
	initial.Peers = append([]PeerResult(nil), peerResults...)
	if selfRes != nil {
		s := *selfRes
		initial.Self = &s
	}
	m.mu.Unlock()

	go m.runJob(jobCtx, act, jobID, jobDir, mode, delivery, tag, selected, req.IncludeSelf, req.Uploads)
	return initial, nil
}

func selectPeers(all []catalog.TunnelConfig, names []string) []catalog.TunnelConfig {
	if len(names) == 0 {
		return all
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		if t := strings.TrimSpace(n); t != "" {
			want[t] = true
		}
	}
	var out []catalog.TunnelConfig
	for _, tc := range all {
		if want[tc.Name] {
			out = append(out, tc)
		}
	}
	return out
}

type bundleCandidate struct {
	bundle UploadedBundle
	arches []string
}

type releaseCache struct {
	mu    sync.Mutex
	items map[string]*releaseCacheEntry
}

type releaseCacheEntry struct {
	done chan struct{}
	dl   *DownloadedRelease
	err  error
}

func (m *Manager) getCachedRelease(ctx context.Context, cache *releaseCache, tag, arch, jobDir string) (*DownloadedRelease, error) {
	key := NormalizeArch(arch)
	cache.mu.Lock()
	if ent, ok := cache.items[key]; ok {
		cache.mu.Unlock()
		select {
		case <-ent.done:
			return ent.dl, ent.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	ent := &releaseCacheEntry{done: make(chan struct{})}
	cache.items[key] = ent
	cache.mu.Unlock()

	dl, err := m.fetcher().DownloadRelease(ctx, tag, key, jobDir)
	ent.dl, ent.err = dl, err
	close(ent.done)
	return dl, err
}

func matchUploadBundle(candidates []bundleCandidate, targetArch string) (UploadedBundle, error) {
	targetArch = NormalizeArch(targetArch)
	foundSet := make(map[string]bool)
	for _, c := range candidates {
		for _, a := range c.arches {
			foundSet[a] = true
			if a == targetArch {
				return c.bundle, nil
			}
		}
	}
	found := make([]string, 0, len(foundSet))
	for a := range foundSet {
		found = append(found, a)
	}
	sort.Strings(found)
	desc := "none"
	if len(found) > 0 {
		desc = strings.Join(found, ",")
	}
	return UploadedBundle{}, fmt.Errorf("arch mismatch (peer=%s, bundle=%s)", targetArch, desc)
}

func (m *Manager) runJob(
	ctx context.Context,
	act *activeJob,
	jobID, jobDir, mode, delivery, tag string,
	peers []catalog.TunnelConfig,
	includeSelf bool,
	uploads []UploadedBundle,
) {
	defer func() {
		act.cancel()
		_ = os.RemoveAll(jobDir)
		m.mu.Lock()
		m.last.Running = false
		m.last.FinishedAt = m.now()
		m.active = nil
		m.mu.Unlock()
		close(act.done)
	}()

	var candidates []bundleCandidate
	if mode == "upload" {
		for _, up := range uploads {
			arches, err := InspectBundleArches(up.Path)
			if err != nil {
				m.failJob(peers, includeSelf, err.Error())
				return
			}
			candidates = append(candidates, bundleCandidate{bundle: up, arches: arches})
		}
	}

	// Step A: bounded parallel preflight across selected remote peers.
	preflights := make([]PeerInfo, len(peers))
	if len(peers) > 0 {
		sem := make(chan struct{}, MaxPreflightConcurrency)
		var wg sync.WaitGroup
		for i, tc := range peers {
			wg.Go(func() {
				if ctx.Err() != nil {
					m.updatePeer(i, func(p *PeerResult) { p.Stage = "cancelled" })
					return
				}
				m.updatePeer(i, func(p *PeerResult) { p.Stage = "preflight" })
				sem <- struct{}{}
				info := m.preflightOne(ctx, tc)
				<-sem
				preflights[i] = info
				m.updatePeer(i, func(p *PeerResult) {
					p.Arch = info.Arch
					p.OldVersion = info.Version
					if ctx.Err() != nil {
						p.Stage = "cancelled"
					} else if !info.Reachable {
						p.Stage = "failed"
						p.Error = info.Reason
					} else if !info.Allowed {
						p.Stage = "skipped"
						p.Error = info.Reason
					}
				})
			})
		}
		wg.Wait()
	}

	// Step B: stream & apply to ALL eligible remote peers FIRST (hub last!).
	cache := &releaseCache{items: make(map[string]*releaseCacheEntry)}
	if len(peers) > 0 && ctx.Err() == nil {
		sem := make(chan struct{}, MaxConcurrentStreams)
		var wg sync.WaitGroup
		for i, tc := range peers {
			info := preflights[i]
			if !info.Reachable || !info.Allowed {
				continue
			}
			wg.Go(func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				if ctx.Err() != nil {
					m.updatePeer(i, func(p *PeerResult) { p.Stage = "cancelled" })
					return
				}
				m.updateRemotePeer(ctx, i, tc, info.Arch, mode, delivery, tag, jobDir, cache, candidates)
			})
		}
		wg.Wait()
	}

	// Step C: apply to the Hub ONLY after every remote peer has completed.
	if includeSelf {
		if ctx.Err() != nil {
			m.updateSelf(func(s *PeerResult) { s.Stage = "cancelled" })
		} else {
			m.updateSelfHub(ctx, jobID, jobDir, mode, tag, cache, candidates)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		m.last.State = "cancelled"
		for i := range m.last.Peers {
			if m.last.Peers[i].Stage == "queued" || m.last.Peers[i].Stage == "preflight" || m.last.Peers[i].Stage == "streaming" {
				m.last.Peers[i].Stage = "cancelled"
			}
		}
		if m.last.Self != nil && (m.last.Self.Stage == "queued" || m.last.Self.Stage == "verifying" || m.last.Self.Stage == "applying") {
			m.last.Self.Stage = "cancelled"
		}
		return
	}
	hasFailure := false
	for _, p := range m.last.Peers {
		if p.Stage == "failed" {
			hasFailure = true
			break
		}
	}
	if m.last.Self != nil && m.last.Self.Stage == "failed" {
		hasFailure = true
	}
	if hasFailure {
		m.last.State = "failed"
	} else {
		m.last.State = "completed"
	}
}

func (m *Manager) failJob(peers []catalog.TunnelConfig, includeSelf bool, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.last.State = "failed"
	m.last.Error = msg
	for i := range peers {
		if i < len(m.last.Peers) {
			m.last.Peers[i].Stage = "failed"
			m.last.Peers[i].Error = msg
		}
	}
	if includeSelf && m.last.Self != nil {
		m.last.Self.Stage = "failed"
		m.last.Self.Error = msg
	}
}

func (m *Manager) updateRemotePeer(
	ctx context.Context,
	idx int,
	tc catalog.TunnelConfig,
	peerArch, mode, delivery, tag, jobDir string,
	cache *releaseCache,
	candidates []bundleCandidate,
) {
	if mode == "github" && delivery == "peer_direct" {
		m.updatePeer(idx, func(p *PeerResult) { p.Stage = "applying" })
		resp, err := m.callPeerPullGitHub(ctx, tc, tag)
		if err == nil && resp.OK {
			m.updatePeer(idx, func(p *PeerResult) {
				p.Stage = "updated"
				p.Percent = 100
				p.NewVersion = resp.Version
			})
			return
		}
		if ctx.Err() != nil {
			m.updatePeer(idx, func(p *PeerResult) { p.Stage = "cancelled" })
			return
		}
		// Only fall back to hub relay when the peer couldn't reach GitHub.
		if err == nil && resp.Stage != "download_failed" {
			m.updatePeer(idx, func(p *PeerResult) {
				p.Stage = "failed"
				p.Error = resp.Error
			})
			return
		}
	}

	var bundle UploadedBundle
	if mode == "github" {
		dl, err := m.getCachedRelease(ctx, cache, tag, peerArch, jobDir)
		if err != nil {
			m.updatePeer(idx, func(p *PeerResult) {
				if ctx.Err() != nil {
					p.Stage = "cancelled"
				} else {
					p.Stage = "failed"
					p.Error = err.Error()
				}
			})
			return
		}
		bundle = UploadedBundle{Path: dl.Path, SHA256: dl.SHA256, Size: dl.Size}
	} else {
		var err error
		bundle, err = matchUploadBundle(candidates, peerArch)
		if err != nil {
			m.updatePeer(idx, func(p *PeerResult) {
				p.Stage = "failed"
				p.Error = err.Error()
			})
			return
		}
	}

	if err := ensureUploadedMeta(&bundle); err != nil {
		m.updatePeer(idx, func(p *PeerResult) {
			p.Stage = "failed"
			p.Error = err.Error()
		})
		return
	}

	m.updatePeer(idx, func(p *PeerResult) {
		p.Stage = "streaming"
		p.TotalBytes = bundle.Size
		p.BytesSent = 0
		p.Percent = 0
	})
	resp, err := m.callPeerApplyStream(ctx, tc, bundle, func(sent, total int64) {
		pct := 0
		if total > 0 {
			pct = int(sent * 100 / total)
			if pct > 99 {
				pct = 99
			}
		}
		m.updatePeer(idx, func(p *PeerResult) {
			p.BytesSent = sent
			p.TotalBytes = total
			p.Percent = pct
			if sent >= total {
				p.Stage = "verifying"
			}
		})
	})
	if err != nil {
		m.updatePeer(idx, func(p *PeerResult) {
			if ctx.Err() != nil {
				p.Stage = "cancelled"
			} else {
				p.Stage = "failed"
				p.Error = err.Error()
			}
		})
		return
	}
	if !resp.OK {
		m.updatePeer(idx, func(p *PeerResult) {
			if resp.Stage == "rejected" {
				p.Stage = "skipped"
			} else {
				p.Stage = "failed"
			}
			p.Error = resp.Error
		})
		return
	}
	m.updatePeer(idx, func(p *PeerResult) {
		p.Stage = "updated"
		p.Percent = 100
		p.NewVersion = resp.Version
	})
}

func (m *Manager) updateSelfHub(
	ctx context.Context,
	jobID, jobDir, mode, tag string,
	cache *releaseCache,
	candidates []bundleCandidate,
) {
	arch := m.selfArch()
	var bundlePath string
	if mode == "github" {
		m.updateSelf(func(s *PeerResult) { s.Stage = "verifying" })
		dl, err := m.getCachedRelease(ctx, cache, tag, arch, jobDir)
		if err != nil {
			m.updateSelf(func(s *PeerResult) {
				s.Stage = "failed"
				s.Error = err.Error()
			})
			return
		}
		bundlePath = dl.Path
	} else {
		up, err := matchUploadBundle(candidates, arch)
		if err != nil {
			m.updateSelf(func(s *PeerResult) {
				s.Stage = "failed"
				s.Error = err.Error()
			})
			return
		}
		bundlePath = up.Path
	}

	m.updateSelf(func(s *PeerResult) { s.Stage = "verifying"; s.Percent = 50 })
	stageDir := filepath.Join(jobDir, "self-extract")
	verified, err := ExtractAndVerifyBundle(bundlePath, stageDir, arch)
	if err != nil {
		m.updateSelf(func(s *PeerResult) {
			s.Stage = "failed"
			s.Error = err.Error()
		})
		return
	}
	m.updateSelf(func(s *PeerResult) { s.Stage = "applying"; s.Percent = 80 })
	res, err := m.applier().Apply(ctx, jobID, verified, m.selfUnit())
	if err != nil {
		m.updateSelf(func(s *PeerResult) {
			s.Stage = "failed"
			s.Error = err.Error()
		})
		return
	}
	m.updateSelf(func(s *PeerResult) {
		s.Stage = "updated"
		s.Percent = 100
		s.NewVersion = res.Version
	})
}

func ensureUploadedMeta(b *UploadedBundle) error {
	if b.Size > 0 && len(b.SHA256) == 64 {
		return nil
	}
	f, err := os.Open(b.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() <= 0 || fi.Size() > MaxCompressedSize {
		return fmt.Errorf("%w: size %d exceeds limit %d", ErrArchiveTooLarge, fi.Size(), MaxCompressedSize)
	}
	h := sha256.New()
	buf := make([]byte, StreamChunkSize)
	n, err := io.CopyBuffer(h, io.LimitReader(f, MaxCompressedSize+1), buf)
	if err != nil {
		return err
	}
	if n > MaxCompressedSize {
		return ErrArchiveTooLarge
	}
	b.Size = n
	b.SHA256 = hex.EncodeToString(h.Sum(nil))
	return nil
}

func (m *Manager) callPeerPullGitHub(ctx context.Context, tc catalog.TunnelConfig, tag string) (ApplyResponse, error) {
	conn, err := m.dialPeer(ctx, tc)
	if err != nil {
		return ApplyResponse{}, err
	}
	defer conn.Close()
	sc, err := clientHandshake(ctx, conn, tc.Token, m.now)
	if err != nil {
		return ApplyResponse{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = sc.Close() })
	defer stop()

	if err := sc.writeJSON(Request{Op: OpPullGitHub, Version: tag}, frameIOTimeout); err != nil {
		return ApplyResponse{}, err
	}
	var resp ApplyResponse
	if err := sc.readJSON(&resp, 5*time.Minute); err != nil {
		return ApplyResponse{}, err
	}
	return resp, nil
}

func (m *Manager) callPeerApplyStream(ctx context.Context, tc catalog.TunnelConfig, bundle UploadedBundle, progress func(sent, total int64)) (ApplyResponse, error) {
	f, err := os.Open(bundle.Path)
	if err != nil {
		return ApplyResponse{}, err
	}
	defer f.Close()

	conn, err := m.dialPeer(ctx, tc)
	if err != nil {
		return ApplyResponse{}, err
	}
	defer conn.Close()
	sc, err := clientHandshake(ctx, conn, tc.Token, m.now)
	if err != nil {
		return ApplyResponse{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = sc.Close() })
	defer stop()

	if err := sc.writeJSON(Request{
		Op:             OpApplyStream,
		ExpectedSHA256: bundle.SHA256,
		TotalSize:      bundle.Size,
	}, frameIOTimeout); err != nil {
		return ApplyResponse{}, err
	}
	var ready ApplyResponse
	if err := sc.readJSON(&ready, frameIOTimeout); err != nil {
		return ApplyResponse{}, err
	}
	if !ready.OK {
		return ready, nil
	}

	buf := make([]byte, StreamChunkSize)
	var sent int64
	for {
		if ctx.Err() != nil {
			return ApplyResponse{}, ctx.Err()
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			if err := sc.writeFrame(frameChunk, buf[:n], streamIOTimeout); err != nil {
				return ApplyResponse{}, err
			}
			sent += int64(n)
			if progress != nil {
				progress(sent, bundle.Size)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return ApplyResponse{}, rerr
		}
	}
	if err := sc.writeFrame(frameEOF, nil, frameIOTimeout); err != nil {
		return ApplyResponse{}, err
	}
	var final ApplyResponse
	if err := sc.readJSON(&final, 2*time.Minute); err != nil {
		return ApplyResponse{}, err
	}
	return final, nil
}
