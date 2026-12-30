package fleetupdate

import (
	"context"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunlisten"
	"ctunnel/pkg/version"
)

const (
	// FleetPort is the overlay-only TCP port served by ctunnel agent on 127.0.0.1
	// and local tunnel private IPs (never bound to 0.0.0.0, ::, or public IPs).
	FleetPort = 7723

	// WireMagic identifies the version 1 authenticated fleet update protocol.
	WireMagic = "CTFU\x01"

	// MaxClockSkew limits handshake timestamp drift between hub and peer.
	MaxClockSkew = 60 * time.Second

	// MaxNonceCache bounds the single-use replay protection cache.
	MaxNonceCache = 4096
	// NonceTTL exceeds 2*MaxClockSkew so replayed nonces stay rejected past skew expiry.
	NonceTTL = 150 * time.Second

	// MaxRateKeys bounds the per-remote rate limiter map.
	MaxRateKeys = 4096
	// MaxAuthFailsPerMin caps authentication failures per remote within one minute.
	MaxAuthFailsPerMin = 10
	// RateLimitWindow is the sliding/reset window for auth failure counting.
	RateLimitWindow = time.Minute

	// MaxConcurrentRPC caps simultaneous active RPC connections handled by an agent.
	MaxConcurrentRPC = 4

	// MaxFrameSize caps encrypted AEAD frame size on the wire (40 KiB).
	MaxFrameSize = 40 << 10

	handshakeTimeout = 10 * time.Second
	frameIOTimeout   = 30 * time.Second
	streamIOTimeout  = 60 * time.Second

	tunnelIDLen = 16
	nonceLen    = 24
	proofLen    = 32

	frameJSON  byte = 0x01
	frameChunk byte = 0x02
	frameEOF   byte = 0x03

	// OpPreflight queries peer version, arch, disk space, and kill-switch policy.
	OpPreflight = "preflight"
	// OpApplyStream streams a .tar.gz release bundle directly to peer disk and applies it.
	OpApplyStream = "apply_stream"
	// OpPullGitHub instructs the peer to fetch and apply a pinned official GitHub release.
	OpPullGitHub = "pull_github"

	hkdfInfoID     = "ctunnel/fleet-update/v1/id"
	hkdfSaltMaster = "ctunnel/fleet-update/v1/master"
)

var (
	// ErrAuthFailed is returned when handshake authentication fails.
	ErrAuthFailed = errors.New("fleet update authentication failed")
	// ErrReplayDetected is returned when a handshake nonce was already used.
	ErrReplayDetected = errors.New("replayed handshake nonce")
	// ErrClockSkew is returned when handshake timestamp exceeds MaxClockSkew.
	ErrClockSkew = errors.New("handshake timestamp outside allowed clock skew")
	// ErrRateLimited is returned when a remote exceeds MaxAuthFailsPerMin or concurrency cap.
	ErrRateLimited = errors.New("fleet update rate limit exceeded")
	// ErrRemoteDisabled is returned when FleetUpdateDisabled is true on the target server.
	ErrRemoteDisabled = errors.New("remote fleet updates are disabled on this server")
)

// DeriveTunnelID computes the 16-byte HMAC-SHA256 tunnel identifier from tc.Token
// without sending the raw secret over the wire.
func DeriveTunnelID(token string) ([tunnelIDLen]byte, error) {
	var id [tunnelIDLen]byte
	if token == "" {
		return id, errors.New("empty tunnel token")
	}
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(hkdfInfoID))
	copy(id[:], mac.Sum(nil)[:tunnelIDLen])
	return id, nil
}

// DeriveMasterKey derives the 32-byte HKDF-SHA256 master key from tc.Token and tunnelID.
func DeriveMasterKey(token string, tunnelID [tunnelIDLen]byte) ([]byte, error) {
	if token == "" {
		return nil, errors.New("empty tunnel token")
	}
	return hkdf.Key(sha256.New, []byte(token), []byte(hkdfSaltMaster), string(tunnelID[:]), 32)
}

func deriveSessionKeys(masterKey []byte, clientNonce, serverNonce [nonceLen]byte) (c2sKey, s2cKey []byte, err error) {
	salt := make([]byte, nonceLen*2)
	copy(salt[:nonceLen], clientNonce[:])
	copy(salt[nonceLen:], serverNonce[:])
	c2sKey, err = hkdf.Key(sha256.New, masterKey, salt, "c2s", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	s2cKey, err = hkdf.Key(sha256.New, masterKey, salt, "s2c", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	return c2sKey, s2cKey, nil
}

func computeAuthProof(masterKey []byte, label string, tunnelID [tunnelIDLen]byte, clientNonce, serverNonce [nonceLen]byte, ts int64) [proofLen]byte {
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(ts))
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte(label))
	mac.Write(tunnelID[:])
	mac.Write(clientNonce[:])
	mac.Write(serverNonce[:])
	mac.Write(tsBuf[:])
	var out [proofLen]byte
	copy(out[:], mac.Sum(nil))
	return out
}

type nonceKey [tunnelIDLen + nonceLen]byte

type nonceCache struct {
	mu      sync.Mutex
	entries map[nonceKey]time.Time
	maxSize int
	ttl     time.Duration
}

func newNonceCache(maxSize int, ttl time.Duration) *nonceCache {
	return &nonceCache{
		entries: make(map[nonceKey]time.Time),
		maxSize: maxSize,
		ttl:     ttl,
	}
}

func makeNonceKey(id [tunnelIDLen]byte, nonce [nonceLen]byte) nonceKey {
	var k nonceKey
	copy(k[:tunnelIDLen], id[:])
	copy(k[tunnelIDLen:], nonce[:])
	return k
}

func (c *nonceCache) pruneLocked(now time.Time) {
	for k, exp := range c.entries {
		if !now.Before(exp) {
			delete(c.entries, k)
		}
	}
}

func (c *nonceCache) has(id [tunnelIDLen]byte, nonce [nonceLen]byte, now time.Time) bool {
	k := makeNonceKey(id, nonce)
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.entries[k]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(c.entries, k)
		return false
	}
	return true
}

// commit atomically checks and records (id, nonce). Returns false on replay.
func (c *nonceCache) commit(id [tunnelIDLen]byte, nonce [nonceLen]byte, now time.Time) bool {
	k := makeNonceKey(id, nonce)
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[k]; ok && now.Before(exp) {
		return false
	}
	if len(c.entries) >= c.maxSize {
		c.pruneLocked(now)
	}
	if len(c.entries) >= c.maxSize {
		var oldestKey nonceKey
		var oldestExp time.Time
		first := true
		for ek, exp := range c.entries {
			if first || exp.Before(oldestExp) {
				oldestKey, oldestExp = ek, exp
				first = false
			}
		}
		if !first {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[k] = now.Add(c.ttl)
	return true
}

type rateEntry struct {
	fails   int
	resetAt time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	entries map[string]*rateEntry
	maxKeys int
	maxFail int
	window  time.Duration
}

func newRateLimiter(maxKeys, maxFail int, window time.Duration) *rateLimiter {
	return &rateLimiter{
		entries: make(map[string]*rateEntry),
		maxKeys: maxKeys,
		maxFail: maxFail,
		window:  window,
	}
}

func (r *rateLimiter) pruneLocked(now time.Time) {
	for k, e := range r.entries {
		if !now.Before(e.resetAt) {
			delete(r.entries, k)
		}
	}
}

func (r *rateLimiter) allow(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[key]
	if !ok {
		return true
	}
	if !now.Before(e.resetAt) {
		delete(r.entries, key)
		return true
	}
	return e.fails < r.maxFail
}

func (r *rateLimiter) recordFailure(key string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[key]
	if !ok || !now.Before(e.resetAt) {
		if !ok && len(r.entries) >= r.maxKeys {
			r.pruneLocked(now)
		}
		if !ok && len(r.entries) >= r.maxKeys {
			var oldestKey string
			var oldestTime time.Time
			for k, ent := range r.entries {
				if oldestKey == "" || ent.resetAt.Before(oldestTime) {
					oldestKey, oldestTime = k, ent.resetAt
				}
			}
			if oldestKey != "" {
				delete(r.entries, oldestKey)
			}
		}
		e = &rateEntry{resetAt: now.Add(r.window)}
		r.entries[key] = e
	}
	e.fails++
}

func remoteRateKey(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	raw := addr.String()
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() != nil {
				return ip.String()
			}
			return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
		}
		return host
	}
	return raw
}

type secureConn struct {
	conn    net.Conn
	send    cipher.AEAD
	recv    cipher.AEAD
	sendSeq uint64
	recvSeq uint64
	sendMu  sync.Mutex
	recvMu  sync.Mutex
	lenBuf  [4]byte
	encBuf  []byte
}

func newSecureConn(conn net.Conn, sendKey, recvKey []byte) (*secureConn, error) {
	sendAEAD, err := chacha20poly1305.New(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := chacha20poly1305.New(recvKey)
	if err != nil {
		return nil, err
	}
	return &secureConn{
		conn: conn,
		send: sendAEAD,
		recv: recvAEAD,
	}, nil
}

func seqNonce(seq uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func (sc *secureConn) writeFrame(frameType byte, payload []byte, timeout time.Duration) error {
	sc.sendMu.Lock()
	defer sc.sendMu.Unlock()
	if sc.sendSeq == math.MaxUint64 {
		return errors.New("frame sequence exhausted")
	}
	plainLen := 1 + len(payload)
	if plainLen+sc.send.Overhead() > MaxFrameSize {
		return fmt.Errorf("frame size %d exceeds maximum %d", plainLen+sc.send.Overhead(), MaxFrameSize)
	}
	if cap(sc.encBuf) < plainLen+sc.send.Overhead() {
		sc.encBuf = make([]byte, plainLen+sc.send.Overhead())
	}
	plain := sc.encBuf[:plainLen]
	plain[0] = frameType
	copy(plain[1:], payload)

	nonce := seqNonce(sc.sendSeq)
	sc.sendSeq++
	sealed := sc.send.Seal(sc.encBuf[:0], nonce[:], plain, nonce[:])
	binary.BigEndian.PutUint32(sc.lenBuf[:], uint32(len(sealed)))

	_ = sc.conn.SetWriteDeadline(time.Now().Add(timeout))
	if err := writeAll(sc.conn, sc.lenBuf[:]); err != nil {
		return err
	}
	return writeAll(sc.conn, sealed)
}

func (sc *secureConn) readFrame(timeout time.Duration) (byte, []byte, error) {
	sc.recvMu.Lock()
	defer sc.recvMu.Unlock()
	if sc.recvSeq == math.MaxUint64 {
		return 0, nil, errors.New("frame sequence exhausted")
	}
	_ = sc.conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(sc.conn, sc.lenBuf[:]); err != nil {
		return 0, nil, err
	}
	cipherLen := int(binary.BigEndian.Uint32(sc.lenBuf[:]))
	if cipherLen < sc.recv.Overhead()+1 || cipherLen > MaxFrameSize {
		return 0, nil, fmt.Errorf("invalid frame length %d", cipherLen)
	}
	buf := make([]byte, cipherLen)
	if _, err := io.ReadFull(sc.conn, buf); err != nil {
		return 0, nil, err
	}
	nonce := seqNonce(sc.recvSeq)
	sc.recvSeq++
	plain, err := sc.recv.Open(buf[:0], nonce[:], buf, nonce[:])
	if err != nil {
		return 0, nil, fmt.Errorf("frame authentication failed: %w", err)
	}
	return plain[0], plain[1:], nil
}

func (sc *secureConn) writeJSON(v any, timeout time.Duration) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return sc.writeFrame(frameJSON, raw, timeout)
}

func (sc *secureConn) readJSON(v any, timeout time.Duration) error {
	ft, payload, err := sc.readFrame(timeout)
	if err != nil {
		return err
	}
	if ft != frameJSON {
		return fmt.Errorf("expected JSON frame, got type 0x%02x", ft)
	}
	return json.Unmarshal(payload, v)
}

func (sc *secureConn) Close() error { return sc.conn.Close() }

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// Request is sent from Hub to Peer over the mutually authenticated AEAD channel.
type Request struct {
	Op             string `json:"op"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	TotalSize      int64  `json:"total_size,omitempty"`
	Version        string `json:"version,omitempty"`
}

// PreflightResponse describes the peer's current state and update eligibility.
type PreflightResponse struct {
	Version       string `json:"version"`
	Arch          string `json:"arch"`
	OS            string `json:"os"`
	Hostname      string `json:"hostname"`
	FreeDiskBytes uint64 `json:"free_disk_bytes"`
	Allowed       bool   `json:"allowed"`
	Reason        string `json:"reason,omitempty"`
}

// ApplyResponse reports the outcome of OP_APPLY_STREAM or OP_PULL_GITHUB.
type ApplyResponse struct {
	OK      bool   `json:"ok"`
	Stage   string `json:"stage"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

func clientHandshake(ctx context.Context, conn net.Conn, token string, now func() time.Time) (*secureConn, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	tunnelID, err := DeriveTunnelID(token)
	if err != nil {
		return nil, err
	}
	masterKey, err := DeriveMasterKey(token, tunnelID)
	if err != nil {
		return nil, err
	}
	var clientNonce [nonceLen]byte
	if _, err := rand.Read(clientNonce[:]); err != nil {
		return nil, err
	}
	ts := now().Unix()

	var hello [len(WireMagic) + tunnelIDLen + nonceLen + 8]byte
	off := copy(hello[:], WireMagic)
	off += copy(hello[off:], tunnelID[:])
	off += copy(hello[off:], clientNonce[:])
	binary.BigEndian.PutUint64(hello[off:], uint64(ts))

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := writeAll(conn, hello[:]); err != nil {
		return nil, err
	}

	var reply [nonceLen + proofLen]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	var serverNonce [nonceLen]byte
	copy(serverNonce[:], reply[:nonceLen])
	wantServerProof := computeAuthProof(masterKey, "server-auth", tunnelID, clientNonce, serverNonce, ts)
	if subtle.ConstantTimeCompare(reply[nonceLen:], wantServerProof[:]) != 1 {
		return nil, ErrAuthFailed
	}

	clientProof := computeAuthProof(masterKey, "client-auth", tunnelID, clientNonce, serverNonce, ts)
	if err := writeAll(conn, clientProof[:]); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	c2sKey, s2cKey, err := deriveSessionKeys(masterKey, clientNonce, serverNonce)
	if err != nil {
		return nil, err
	}
	return newSecureConn(conn, c2sKey, s2cKey)
}

func (s *AgentServer) serverHandshake(ctx context.Context, conn net.Conn, store *catalog.Store) (*secureConn, catalog.TunnelConfig, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	now := s.now()
	rateKey := remoteRateKey(conn.RemoteAddr())
	if !s.limiter.allow(rateKey, now) {
		return nil, catalog.TunnelConfig{}, ErrRateLimited
	}

	var hello [len(WireMagic) + tunnelIDLen + nonceLen + 8]byte
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, err := io.ReadFull(conn, hello[:]); err != nil {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	if string(hello[:len(WireMagic)]) != WireMagic {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrAuthFailed
	}

	var clientID [tunnelIDLen]byte
	var clientNonce [nonceLen]byte
	off := len(WireMagic)
	off += copy(clientID[:], hello[off:off+tunnelIDLen])
	off += copy(clientNonce[:], hello[off:off+nonceLen])
	ts := int64(binary.BigEndian.Uint64(hello[off:]))

	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(MaxClockSkew/time.Second) {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrClockSkew
	}

	// Scan every tunnel with constant-time ID comparison (no early exit).
	var matched catalog.TunnelConfig
	var matchedFound int
	for _, tc := range store.Tunnels {
		if tc.Token == "" {
			continue
		}
		candID, err := DeriveTunnelID(tc.Token)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(candID[:], clientID[:]) == 1 {
			matched = tc
			matchedFound = 1
		}
	}
	if matchedFound != 1 {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrAuthFailed
	}
	if s.nonces.has(clientID, clientNonce, now) {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrReplayDetected
	}

	masterKey, err := DeriveMasterKey(matched.Token, clientID)
	if err != nil {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrAuthFailed
	}
	var serverNonce [nonceLen]byte
	if _, err := rand.Read(serverNonce[:]); err != nil {
		return nil, catalog.TunnelConfig{}, err
	}
	serverProof := computeAuthProof(masterKey, "server-auth", clientID, clientNonce, serverNonce, ts)
	var reply [nonceLen + proofLen]byte
	copy(reply[:nonceLen], serverNonce[:])
	copy(reply[nonceLen:], serverProof[:])
	if err := writeAll(conn, reply[:]); err != nil {
		return nil, catalog.TunnelConfig{}, err
	}

	var clientProof [proofLen]byte
	if _, err := io.ReadFull(conn, clientProof[:]); err != nil {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrAuthFailed
	}
	wantClientProof := computeAuthProof(masterKey, "client-auth", clientID, clientNonce, serverNonce, ts)
	if subtle.ConstantTimeCompare(clientProof[:], wantClientProof[:]) != 1 {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrAuthFailed
	}
	if !s.nonces.commit(clientID, clientNonce, s.now()) {
		s.limiter.recordFailure(rateKey, now)
		return nil, catalog.TunnelConfig{}, ErrReplayDetected
	}
	_ = conn.SetDeadline(time.Time{})

	c2sKey, s2cKey, err := deriveSessionKeys(masterKey, clientNonce, serverNonce)
	if err != nil {
		return nil, catalog.TunnelConfig{}, err
	}
	sc, err := newSecureConn(conn, s2cKey, c2sKey)
	if err != nil {
		return nil, catalog.TunnelConfig{}, err
	}
	return sc, matched, nil
}

// AgentServer handles mutually authenticated Fleet Update RPCs over overlay listeners.
type AgentServer struct {
	StoreDir    string
	StagingRoot string
	SelfVersion string
	SelfArch    string
	SelfUnit    string
	Fetcher     *Fetcher
	Applier     *Applier
	Now         func() time.Time

	nonces  *nonceCache
	limiter *rateLimiter
	sem     chan struct{}
}

// NewAgentServer constructs an AgentServer with default limits and Linux paths.
func NewAgentServer(storeDir string) *AgentServer {
	return &AgentServer{
		StoreDir:    storeDir,
		StagingRoot: DefaultStagingRoot,
		SelfVersion: version.Version,
		SelfArch:    NormalizeArch(runtime.GOARCH),
		SelfUnit:    "ctunnel-agent.service",
		Fetcher:     NewFetcher(storeDir),
		Applier:     NewApplier(),
		Now:         time.Now,
		nonces:      newNonceCache(MaxNonceCache, NonceTTL),
		limiter:     newRateLimiter(MaxRateKeys, MaxAuthFailsPerMin, RateLimitWindow),
		sem:         make(chan struct{}, MaxConcurrentRPC),
	}
}

func (s *AgentServer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *AgentServer) ensureInit() {
	if s.nonces == nil {
		s.nonces = newNonceCache(MaxNonceCache, NonceTTL)
	}
	if s.limiter == nil {
		s.limiter = newRateLimiter(MaxRateKeys, MaxAuthFailsPerMin, RateLimitWindow)
	}
	if s.sem == nil {
		s.sem = make(chan struct{}, MaxConcurrentRPC)
	}
	if s.StagingRoot == "" {
		s.StagingRoot = DefaultStagingRoot
	}
	if s.SelfVersion == "" {
		s.SelfVersion = version.Version
	}
	if s.SelfArch == "" {
		s.SelfArch = NormalizeArch(runtime.GOARCH)
	}
	if s.SelfUnit == "" {
		s.SelfUnit = "ctunnel-agent.service"
	}
	if s.Fetcher == nil {
		s.Fetcher = NewFetcher(s.StoreDir)
	}
	if s.Applier == nil {
		s.Applier = NewApplier()
	}
}

// ServeAgent sweeps stale staging dirs once and listens strictly on 127.0.0.1:7723
// and local tunnel private IPs via tunlisten.ServeAll until ctx is cancelled.
func ServeAgent(ctx context.Context, storeDir string) error {
	SweepStaleStaging(DefaultStagingRoot, time.Hour)
	srv := NewAgentServer(storeDir)
	return tunlisten.ServeAll(ctx, FleetPort, func() []string { return tunlisten.TunnelIPs(storeDir) }, func(lctx context.Context, ln net.Listener) {
		srv.ServeListener(lctx, ln)
	})
}

// ServeListener accepts and serves Fleet Update RPC connections on ln until ctx ends.
func (s *AgentServer) ServeListener(ctx context.Context, ln net.Listener) {
	s.ensureInit()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		select {
		case s.sem <- struct{}{}:
			wg.Go(func() {
				defer func() { <-s.sem }()
				s.ServeConn(ctx, conn)
			})
		default:
			_ = conn.Close()
		}
	}
}

// ServeConn authenticates and serves a single RPC request on conn, then closes conn.
func (s *AgentServer) ServeConn(ctx context.Context, conn net.Conn) {
	s.ensureInit()
	defer conn.Close()

	store, err := catalog.LoadStore(s.StoreDir)
	if err != nil {
		return
	}
	sc, _, err := s.serverHandshake(ctx, conn, store)
	if err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = sc.Close() })
	defer stop()

	var req Request
	if err := sc.readJSON(&req, frameIOTimeout); err != nil {
		return
	}
	switch req.Op {
	case OpPreflight:
		s.handlePreflight(sc, store)
	case OpApplyStream:
		s.handleApplyStream(ctx, sc, store, req)
	case OpPullGitHub:
		s.handlePullGitHub(ctx, sc, store, req)
	default:
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: "unknown RPC op"}, frameIOTimeout)
	}
}

func (s *AgentServer) handlePreflight(sc *secureConn, store *catalog.Store) {
	host, _ := os.Hostname()
	resp := PreflightResponse{
		Version:       s.SelfVersion,
		Arch:          s.SelfArch,
		OS:            runtime.GOOS,
		Hostname:      host,
		FreeDiskBytes: freeDiskBytes(s.StagingRoot),
		Allowed:       !store.FleetUpdateDisabled,
	}
	if resp.FreeDiskBytes == 0 {
		resp.FreeDiskBytes = freeDiskBytes(filepath.Dir(s.StagingRoot))
	}
	if !resp.Allowed {
		resp.Reason = ErrRemoteDisabled.Error()
	}
	_ = sc.writeJSON(resp, frameIOTimeout)
}

func randomJobID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *AgentServer) handleApplyStream(ctx context.Context, sc *secureConn, store *catalog.Store, req Request) {
	if store.FleetUpdateDisabled {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "rejected", Error: ErrRemoteDisabled.Error()}, frameIOTimeout)
		return
	}
	if req.TotalSize <= 0 || req.TotalSize > MaxCompressedSize {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "rejected", Error: fmt.Sprintf("bundle size %d exceeds limit %d", req.TotalSize, MaxCompressedSize)}, frameIOTimeout)
		return
	}
	wantSHA := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))
	if len(wantSHA) != 64 {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "rejected", Error: "invalid expected_sha256"}, frameIOTimeout)
		return
	}
	if _, err := hex.DecodeString(wantSHA); err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "rejected", Error: "invalid expected_sha256"}, frameIOTimeout)
		return
	}
	avail := freeDiskBytes(s.StagingRoot)
	if avail == 0 {
		avail = freeDiskBytes(filepath.Dir(s.StagingRoot))
	}
	if avail > 0 && uint64(req.TotalSize)+uint64(16<<20) > avail {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "rejected", Error: "insufficient free disk space"}, frameIOTimeout)
		return
	}

	jobID := randomJobID()
	jobDir := filepath.Join(s.StagingRoot, "peer-"+jobID)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
		return
	}
	_ = os.Chmod(jobDir, 0o700)
	defer os.RemoveAll(jobDir)

	bundlePath := filepath.Join(jobDir, "bundle.tar.gz")
	f, err := os.OpenFile(bundlePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
		return
	}

	if err := sc.writeJSON(ApplyResponse{OK: true, Stage: "ready"}, frameIOTimeout); err != nil {
		_ = f.Close()
		return
	}

	hasher := sha256.New()
	var received int64
	for {
		if ctx.Err() != nil {
			_ = f.Close()
			return
		}
		ft, payload, err := sc.readFrame(streamIOTimeout)
		if err != nil {
			_ = f.Close()
			return
		}
		switch ft {
		case frameChunk:
			if len(payload) > StreamChunkSize {
				_ = f.Close()
				_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: "stream chunk exceeds 32 KiB limit"}, frameIOTimeout)
				return
			}
			if received+int64(len(payload)) > req.TotalSize {
				_ = f.Close()
				_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: "stream exceeded declared total_size"}, frameIOTimeout)
				return
			}
			if _, err := f.Write(payload); err != nil {
				_ = f.Close()
				_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
				return
			}
			hasher.Write(payload)
			received += int64(len(payload))
		case frameEOF:
			goto doneStream
		default:
			_ = f.Close()
			_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: "unexpected frame during stream"}, frameIOTimeout)
			return
		}
	}

doneStream:
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
		return
	}
	if err := f.Close(); err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
		return
	}
	if received != req.TotalSize {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: fmt.Sprintf("incomplete stream (%d/%d bytes)", received, req.TotalSize)}, frameIOTimeout)
		return
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(wantSHA)) != 1 {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: "stream SHA-256 mismatch"}, frameIOTimeout)
		return
	}

	s.verifyAndApply(ctx, sc, jobID, jobDir, bundlePath)
}

func (s *AgentServer) handlePullGitHub(ctx context.Context, sc *secureConn, store *catalog.Store, req Request) {
	if store.FleetUpdateDisabled {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "rejected", Error: ErrRemoteDisabled.Error()}, frameIOTimeout)
		return
	}
	tag, err := ValidateReleaseTag(req.Version)
	if err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "rejected", Error: err.Error()}, frameIOTimeout)
		return
	}
	jobID := randomJobID()
	jobDir := filepath.Join(s.StagingRoot, "peer-"+jobID)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
		return
	}
	_ = os.Chmod(jobDir, 0o700)
	defer os.RemoveAll(jobDir)

	dl, err := s.Fetcher.DownloadRelease(ctx, tag, s.SelfArch, jobDir)
	if err != nil {
		stage := "download_failed"
		if errors.Is(err, ErrSSRFBlocked) {
			stage = "failed"
		}
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: stage, Error: err.Error()}, frameIOTimeout)
		return
	}
	s.verifyAndApply(ctx, sc, jobID, jobDir, dl.Path)
}

func (s *AgentServer) verifyAndApply(ctx context.Context, sc *secureConn, jobID, jobDir, bundlePath string) {
	stageDir := filepath.Join(jobDir, "extract")
	bundle, err := ExtractAndVerifyBundle(bundlePath, stageDir, s.SelfArch)
	if err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
		return
	}
	res, err := s.Applier.Apply(ctx, jobID, bundle, s.SelfUnit)
	if err != nil {
		_ = sc.writeJSON(ApplyResponse{OK: false, Stage: "failed", Error: err.Error()}, frameIOTimeout)
		return
	}
	_ = sc.writeJSON(ApplyResponse{OK: true, Stage: "updated", Version: res.Version}, frameIOTimeout)
}
