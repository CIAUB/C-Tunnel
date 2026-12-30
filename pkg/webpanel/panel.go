// Package webpanel serves the authenticated management panel: tunnel status, create,
// import, restart, delete, link test and kernel tuning.
package webpanel

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/fleetupdate"
	"ctunnel/pkg/notify"
	"ctunnel/pkg/sysinfo"
	"ctunnel/pkg/tunnel"
	"ctunnel/pkg/version"
)

//go:embed index.html
var indexHTML []byte

const (
	sessionCookie = "ct_session_v2"
	maxBody       = 64 << 10
	loginFailures = 5
	loginLockout  = 5 * time.Minute
)

type Server struct {
	storeDir       string
	listenAddr     string
	sessionKey     [32]byte
	authGeneration atomic.Uint64
	csrfToken      string
	mu             sync.Mutex // serializes changes to state.json and systemd
	limiter        loginLimiter
	sampler        sysinfo.Sampler
	configMu       sync.RWMutex
	panelConfig    PanelConfig
	configErr      error
	reload         chan struct{}
	testSlot       chan struct{}
	tests          map[string]*testDeployment
	testMu         sync.Mutex
	responder      *testResponder
	jobMu          sync.Mutex
	jobs           map[string]*linkTestJob
	peers          peerStatusCache
	telemetryMu    sync.Mutex
	telemetry      *telemetryState
	versionMu      sync.Mutex
	updateMu       sync.Mutex
	versionCached  versionStatus
	versionChecked time.Time
	sampling       atomic.Bool // the background sampler feeds the charts
	bench          benchState  // the last tunnel benchmark
	tgSessions     tgSessionStore
	tgMiniAppMu    sync.Mutex
	tgMiniAppCache tgMiniAppCacheEntry
	fleet          *fleetupdate.Manager
}

type tgMiniAppCacheEntry struct {
	init        bool
	path        string
	store       string
	exists      bool
	modTime     time.Time
	size        int64
	panelDomain string
	panelBase   string
	panelCert   string
	enabled     bool
}

func NewServer(storeDir, listenAddr string) *Server {
	s := &Server{storeDir: storeDir, listenAddr: listenAddr, limiter: loginLimiter{fails: map[string]*failure{}}}
	_, entropyErr := rand.Read(s.sessionKey[:])
	var csrf [16]byte
	_, csrfErr := rand.Read(csrf[:])
	s.csrfToken = hex.EncodeToString(csrf[:])
	s.panelConfig, s.configErr = LoadConfig(storeDir)
	s.configErr = errors.Join(s.configErr, entropyErr, csrfErr)
	s.reload = make(chan struct{}, 1)
	s.testSlot = make(chan struct{}, 1)
	s.tests = make(map[string]*testDeployment)
	s.jobs = make(map[string]*linkTestJob)
	s.telemetry = newTelemetryState()
	s.fleet = fleetupdate.NewManager(storeDir)
	s.restoreTrafficHistory()
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /api/session", s.handleSession)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/telegram", s.handleTelegramAuth)
	mux.HandleFunc("POST /api/logout", s.auth(s.handleLogout))
	mux.HandleFunc("GET /api/overview", s.auth(s.handleOverview))
	mux.HandleFunc("GET /api/sponsor", s.auth(s.handleSponsor))
	mux.HandleFunc("GET /api/sponsor/image", s.auth(s.handleSponsorImage))
	mux.HandleFunc("GET /api/sponsor/media", s.auth(s.handleSponsorImage))
	mux.HandleFunc("GET /api/version", s.auth(s.handleVersion))
	mux.HandleFunc("GET /api/self-update", s.auth(s.handleSelfUpdate))
	mux.HandleFunc("POST /api/self-update", s.auth(s.handleSelfUpdate))
	mux.HandleFunc("GET /api/fleet-update/peers", s.auth(s.handleFleetUpdatePeers))
	mux.HandleFunc("POST /api/fleet-update/policy", s.auth(s.handleFleetUpdatePolicy))
	mux.HandleFunc("POST /api/fleet-update/start", s.auth(s.handleFleetUpdateStart))
	mux.HandleFunc("GET /api/fleet-update/status", s.auth(s.handleFleetUpdateStatus))
	mux.HandleFunc("POST /api/fleet-update/cancel", s.auth(s.handleFleetUpdateCancel))
	mux.HandleFunc("POST /api/tunnels", s.auth(s.handleCreate))
	mux.HandleFunc("PUT /api/tunnels/{name}", s.auth(s.handleUpdate))
	mux.HandleFunc("POST /api/tunnels/{name}/peer", s.auth(s.handleSetPeer))
	mux.HandleFunc("DELETE /api/tunnels/{name}", s.auth(s.handleDelete))
	mux.HandleFunc("POST /api/tunnels/{name}/restart", s.auth(s.handleRestart))
	mux.HandleFunc("POST /api/tunnels/{name}/start", s.auth(s.handleStart))
	mux.HandleFunc("POST /api/tunnels/{name}/stop", s.auth(s.handleStop))
	mux.HandleFunc("POST /api/tunnels/{name}/quota/reset", s.auth(s.handleQuotaReset))
	mux.HandleFunc("POST /api/tunnels/{name}/quota/add", s.auth(s.handleQuotaAdd))
	mux.HandleFunc("GET /api/tunnels/{name}/logs", s.auth(s.handleLogs))
	mux.HandleFunc("POST /api/restart-all", s.auth(s.handleRestartAll))
	mux.HandleFunc("GET /api/health", s.auth(s.handleHealth))
	mux.HandleFunc("GET /api/backup", s.auth(s.handleBackup))
	mux.HandleFunc("POST /api/backup/restore", s.auth(s.handleRestore))
	mux.HandleFunc("POST /api/import", s.auth(s.handleImport))
	mux.HandleFunc("GET /api/hostips", s.auth(s.handleHostIPs))
	mux.HandleFunc("GET /api/mtu", s.auth(s.handleMTU))
	mux.HandleFunc("POST /api/linktest", s.auth(s.handleLinkTest))
	mux.HandleFunc("POST /api/linktest/verify", s.auth(s.handleLinkTestVerify))
	mux.HandleFunc("POST /api/linktest/server/start", s.auth(s.handleTestServerStart))
	mux.HandleFunc("GET /api/linktest/server", s.auth(s.handleTestServerStatus))
	mux.HandleFunc("POST /api/linktest/server/stop", s.auth(s.handleTestServerStop))
	mux.HandleFunc("POST /api/linktest/jobs", s.auth(s.handleLinkTestStart))
	mux.HandleFunc("GET /api/linktest/jobs/{id}", s.auth(s.handleLinkTestJob))
	mux.HandleFunc("GET /api/linktest/jobs/{id}/stream", s.auth(s.handleLinkTestStream))
	mux.HandleFunc("POST /api/linktest/jobs/{id}/stop", s.auth(s.handleLinkTestStop))
	mux.HandleFunc("POST /api/optimize", s.auth(s.handleOptimize))
	mux.HandleFunc("GET /api/auto-refresh", s.auth(s.handleAutoRefresh))
	mux.HandleFunc("POST /api/auto-refresh", s.auth(s.handleAutoRefresh))
	mux.HandleFunc("GET /api/proxy", s.auth(s.handleProxy))
	mux.HandleFunc("GET /api/telegram", s.auth(s.handleTelegram))
	mux.HandleFunc("POST /api/telegram", s.auth(s.handleTelegram))
	mux.HandleFunc("POST /api/telegram/test", s.auth(s.handleTelegramTest))
	mux.HandleFunc("GET /api/bench", s.auth(s.handleBench))
	mux.HandleFunc("POST /api/bench", s.auth(s.handleBench))
	mux.HandleFunc("POST /api/proxy", s.auth(s.handleProxy))
	mux.HandleFunc("GET /api/settings", s.auth(s.handleSettings))
	mux.HandleFunc("POST /api/settings", s.auth(s.handleSettings))
	mux.HandleFunc("POST /api/deploy-best", s.auth(s.handleDeployBest))
	return s.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.configErr != nil {
			writeJSON(w, 500, map[string]string{"error": "invalid panel configuration; inspect panel.json"})
			return
		}
		c := s.config()
		if !ipAllowed(c.AllowedIPs, clientIP(r)) {
			http.NotFound(w, r)
			return
		}
		if c.Domain != "" {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if !strings.EqualFold(host, c.Domain) {
				http.NotFound(w, r)
				return
			}
		}
		if r.URL.Path == c.BasePath && r.Method == http.MethodGet {
			http.Redirect(w, r, c.BasePath+"/", http.StatusTemporaryRedirect)
			return
		}
		if !strings.HasPrefix(r.URL.Path, c.BasePath+"/") {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == c.BasePath+"/tg-login" {
			if s.handleTelegramTokenQuery(w, r) {
				s.serveIndex(w, r)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				scheme := "http"
				if isHTTPS(r) {
					scheme = "https"
				}
				if err != nil || u.Host != r.Host || u.Scheme != scheme || u.Path != "" || u.User != nil {
					writeJSON(w, 403, map[string]string{"error": "cross-origin request rejected"})
					return
				}
			}
			contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
			if r.URL.Path == c.BasePath+"/api/fleet-update/start" && r.Method == http.MethodPost {
				if contentType != "application/json" && contentType != "multipart/form-data" {
					writeJSON(w, 415, map[string]string{"error": "application/json or multipart/form-data is required"})
					return
				}
			} else if contentType != "application/json" {
				writeJSON(w, 415, map[string]string{"error": "application/json is required"})
				return
			}
		}
		http.StripPrefix(c.BasePath, mux).ServeHTTP(w, r)
	}))
}

// ListenAndServe defaults to HTTP. Valid custom certificates enable HTTPS.
// Settings are applied after draining active requests; no systemd restart is needed.
func (s *Server) ListenAndServe() error { return s.Serve(context.Background()) }

// Serve supports graceful shutdown for supervised and embedded callers.
func (s *Server) Serve(parent context.Context) error {
	if s.configErr != nil {
		return s.configErr
	}
	work, stopWork := context.WithCancel(parent)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		s.background(work)
	}()
	defer func() {
		stopWork()
		<-stopped
		s.saveTrafficHistory()
	}()
	for {
		c := s.config()
		ln, err := net.Listen("tcp", s.listenAddr)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 6 * time.Minute, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10}
		if c.CertFile != "" {
			pair, e := loadPanelCertificate(c)
			if e != nil {
				ln.Close()
				return e
			}
			ln = tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}})
		}
		done := make(chan error, 1)
		go func() { done <- srv.Serve(ln) }()
		select {
		case err = <-done:
			return err
		case <-parent.Done():
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
			_ = srv.Close()
			<-done
			return parent.Err()
		case <-s.reload:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = srv.Shutdown(ctx)
			cancel()
			if err != nil {
				srv.Close()
			}
			<-done
		}
	}
}

// ListenAndServeTLS is retained for callers; transport now follows panel.json.
func (s *Server) ListenAndServeTLS() error { return s.ListenAndServe() }

func decodeJSON(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errors.New("invalid JSON payload")
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("only one JSON value is allowed")
	}
	return nil
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		if ip := net.ParseIP(clientIP(r)); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	return false
}

func (s *Server) telegramMiniAppEnabled() bool {
	cfgPath := notify.ConfigPath
	fi, statErr := os.Stat(cfgPath)
	exists := statErr == nil
	var modTime time.Time
	var size int64
	if exists {
		modTime = fi.ModTime()
		size = fi.Size()
	}
	pc := s.config()
	s.tgMiniAppMu.Lock()
	c := s.tgMiniAppCache
	if c.init && c.path == cfgPath && c.store == s.storeDir && c.exists == exists &&
		c.panelDomain == pc.Domain && c.panelBase == pc.BasePath && c.panelCert == pc.CertFile &&
		(!exists || (c.modTime.Equal(modTime) && c.size == size)) {
		s.tgMiniAppMu.Unlock()
		return c.enabled
	}
	s.tgMiniAppMu.Unlock()

	enabled := false
	if exists {
		if cfg, err := notify.LoadConfig(); err == nil && cfg.Configured() {
			enabled = notify.ResolveMiniAppURL(s.storeDir, cfg) != ""
		}
	}
	s.tgMiniAppMu.Lock()
	s.tgMiniAppCache = tgMiniAppCacheEntry{
		init:        true,
		path:        cfgPath,
		store:       s.storeDir,
		exists:      exists,
		modTime:     modTime,
		size:        size,
		panelDomain: pc.Domain,
		panelBase:   pc.BasePath,
		panelCert:   pc.CertFile,
		enabled:     enabled,
	}
	s.tgMiniAppMu.Unlock()
	return enabled
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	panel := servedPanel()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// No other site's window keeps a handle on the panel, no other origin
		// may embed its responses (unless Telegram Mini App is configured), and
		// the page gets no device features.
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), payment=(), clipboard-read=()")
		if isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		frameAncestors := "'none'"
		if s.telegramMiniAppEnabled() {
			frameAncestors = "'self' https://web.telegram.org https://*.telegram.org"
		} else {
			h.Set("X-Frame-Options", "DENY")
		}
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self' "+panel.styleHash+"; script-src 'self' "+panel.scriptHash+"; connect-src 'self'; img-src 'self' data:; media-src 'self'; frame-ancestors "+frameAncestors+"; form-action 'self'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) sign(code string) string {
	mac := hmac.New(sha256.New, s.sessionKey[:])
	mac.Write([]byte("ctunnel-session|" + strconv.FormatUint(s.authGeneration.Load(), 10) + "|" + code))
	return hex.EncodeToString(mac.Sum(nil))
}

// Browsers share cookies between ports and refuse an insecure cookie that
// overlaps an existing Secure cookie. Isolate panels and HTTP/HTTPS sessions so
// an old HTTPS ct_session cookie cannot prevent login after the HTTP migration.
func panelCookieName(r *http.Request, basePath string) string {
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	sum := sha256.Sum256([]byte(scheme + "|" + strings.ToLower(r.Host) + "|" + basePath))
	return sessionCookie + "_" + hex.EncodeToString(sum[:12])
}

func (s *Server) session(r *http.Request) (*http.Cookie, error) {
	return r.Cookie(panelCookieName(r, s.config().BasePath))
}

func (s *Server) newSession(code string) string {
	dur := s.config().sessionDuration()
	expiry := strconv.FormatInt(time.Now().Add(dur).Unix(), 10)
	return expiry + "." + s.sign(code+"|"+expiry)
}
func (s *Server) validSession(value, code string) bool {
	nowTime := s.tgSessions.now()
	if strings.HasPrefix(value, tgSessionPrefix) {
		return s.validTelegramSession(value, code, nowTime)
	}
	expiry, signature, ok := strings.Cut(value, ".")
	if !ok {
		return false
	}
	n, err := strconv.ParseInt(expiry, 10, 64)
	now := nowTime.Unix()
	maxSec := int64(s.config().sessionDuration().Seconds())
	if err != nil || n <= now || n > now+maxSec {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(signature), []byte(s.sign(code+"|"+expiry))) == 1
}

func (s *Server) store() (*catalog.Store, error) { return catalog.LoadStore(s.storeDir) }

// auth requires a valid session cookie; state-changing requests also need the CSRF header.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st, err := s.store()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		c, err := s.session(r)
		if err != nil || !s.validSession(c.Value, st.PanelCode) {
			if err == nil && strings.HasPrefix(c.Value, tgSessionPrefix) {
				s.clearSessionCookie(w, r, s.config())
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if r.Method != http.MethodGet && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrfToken)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid CSRF token"})
			return
		}
		limit := int64(maxBody)
		if r.Method == http.MethodPost && r.URL.Path == "/api/fleet-update/start" {
			limit = maxFleetUploadBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("tg_token") && !s.handleTelegramTokenQuery(w, r) {
		return
	}
	s.serveIndex(w, r)
}

func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(part)
		if tag == "*" || tag == etag || tag == "W/"+etag {
			return true
		}
	}
	return false
}

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(part, ";")
		if !strings.EqualFold(strings.TrimSpace(fields[0]), "gzip") {
			continue
		}
		q := 1.0
		for _, param := range fields[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = parsed
				}
			}
		}
		return q > 0
	}
	return false
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	p := servedPanel()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("ETag", p.etag)
	h.Set("Vary", "Accept-Encoding")
	if etagMatches(r.Header.Get("If-None-Match"), p.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body := p.raw
	if acceptsGzip(r.Header.Get("Accept-Encoding")) && len(p.gz) > 0 {
		h.Set("Content-Encoding", "gzip")
		body = p.gz
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limiterKey is what the login limiter counts failures by: the address for
// IPv4, the /64 for IPv6, since one host usually holds a whole /64 and could
// otherwise get a fresh allowance from each of its addresses.
func limiterKey(addr string) string {
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() != nil {
		return addr
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := limiterKey(clientIP(r))
	if wait := s.limiter.blocked(ip); wait > 0 {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("too many attempts, try again in %d s", int(wait.Seconds())+1)})
		return
	}
	var req struct {
		Code string `json:"code"`
		TOTP string `json:"totp"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Code)), []byte(st.PanelCode)) != 1 {
		s.limiter.fail(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "wrong login code"})
		return
	}
	cfg := s.config()
	if cfg.TOTPEnabled {
		if strings.TrimSpace(req.TOTP) == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "2FA authenticator code required", "totp_required": true})
			return
		}
		if !VerifyTOTP(cfg.TOTPSecret, req.TOTP, time.Now()) {
			s.limiter.fail(ip)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid 2FA authenticator code", "totp_required": true})
			return
		}
	}
	s.limiter.reset(ip)
	http.SetCookie(w, &http.Cookie{
		Name: panelCookieName(r, cfg.BasePath), Value: s.newSession(st.PanelCode), Path: cfg.BasePath + "/",
		HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: int(cfg.sessionDuration().Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleTelegramAuth verifies EITHER:
//  1. Telegram Mini App (WebApp) signed initData (HMAC-SHA256 with WebAppData), OR
//  2. A signed short-lived bot direct-login token (#tgToken=...) generated for
//     plain HTTP panels where Telegram forbids in-app web_app iframes.
//
// In both cases it confirms admin membership, enforces login rate limits, and
// issues a normal authenticated panel session cookie with no password prompt.
func (s *Server) handleTelegramAuth(w http.ResponseWriter, r *http.Request) {
	ip := limiterKey(clientIP(r))
	if wait := s.limiter.blocked(ip); wait > 0 {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("too many attempts, try again in %d s", int(wait.Seconds())+1)})
		return
	}
	var req struct {
		InitData string `json:"init_data"`
		Token    string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := decodeJSON(r, &req); err != nil || (strings.TrimSpace(req.InitData) == "" && strings.TrimSpace(req.Token) == "") {
		s.limiter.fail(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid Telegram auth payload"})
		return
	}
	tgCfg, err := notify.LoadConfig()
	if err != nil || !tgCfg.Configured() {
		s.limiter.fail(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Telegram bot is not configured"})
		return
	}
	var user notify.WebAppUser
	var linkExp time.Time
	now := s.tgSessions.now()
	authMode := "telegram"
	if strings.TrimSpace(req.InitData) != "" {
		u, err := notify.VerifyInitData(req.InitData, tgCfg.Token, tgCfg.AdminIDs(), now, notify.DefaultInitDataMaxAge)
		if err != nil {
			s.limiter.fail(ip)
			s.clearSessionCookie(w, r, s.config())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized Telegram Mini App session"})
			return
		}
		user = u
	} else {
		uid, exp, err := notify.VerifyPanelLoginTokenDetails(req.Token, tgCfg.Token, tgCfg.AdminIDs(), now)
		if err != nil {
			s.limiter.fail(ip)
			s.clearSessionCookie(w, r, s.config())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": tgExpiredLinkMessage})
			return
		}
		user = notify.WebAppUser{ID: uid}
		linkExp = exp
		authMode = "telegram-link"
	}
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.limiter.reset(ip)
	cfg := s.config()
	s.issueTelegramSessionCookie(w, r, cfg, st.PanelCode, authMode, linkExp)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"auth":       authMode,
		"user_id":    user.ID,
		"username":   user.Username,
		"first_name": user.FirstName,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.stopAllTests()
	s.authGeneration.Add(1)
	s.tgSessions.clearAll()
	http.SetCookie(w, &http.Cookie{Name: panelCookieName(r, s.config().BasePath), Path: s.config().BasePath + "/", HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type tunnelView struct {
	LegacyDirect bool `json:"legacy_direct_l4,omitempty"`
	catalog.TunnelConfig
	Family              string           `json:"family"`
	Legacy              bool             `json:"legacy,omitempty"`
	LiveProfile         string           `json:"live_profile,omitempty"`
	Status              tunnel.Status    `json:"status"`
	Quota               tunnel.QuotaInfo `json:"quota"`
	State               string           `json:"state"`
	PendingPeerIdentity bool             `json:"pending_peer_identity,omitempty"`
	SetupLink           string           `json:"setup_link"`
	SetupCmd            string           `json:"setup_cmd"`
	MikroTik            string           `json:"mikrotik"`
}

func state(s tunnel.Status) string {
	switch {
	case s.Up():
		return "up"
	case s.Service == "active":
		return "awaiting peer"
	default:
		return s.Service
	}
}

type methodView struct {
	catalog.MethodSpec
	SupportsIPv6Endpoint              bool
	DirectAvailable, ReverseAvailable bool
	PinnedTLSRequired                 bool
	StandaloneTestAvailable           bool
}

var cachedMethodViews = sync.OnceValue(func() []methodView {
	methods := make([]methodView, 0, len(catalog.Methods))
	for _, method := range catalog.Methods {
		methods = append(methods, methodView{
			MethodSpec:              method,
			SupportsIPv6Endpoint:    method.SupportsIPv6Endpoint(),
			DirectAvailable:         method.Available(false),
			ReverseAvailable:        method.Available(true),
			PinnedTLSRequired:       method.RequiresPinnedTLS(),
			StandaloneTestAvailable: !method.Legacy && !method.IPv6Underlay,
		})
	}
	return methods
})

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	views := make([]tunnelView, 0, len(st.Tunnels))
	statuses := tunnel.GetStatusesWithUptime(st.Tunnels)
	s.peers.apply(st.Tunnels, statuses, tunnel.VerifyPeers)
	for i, t := range st.Tunnels {
		t.Profile = catalog.EffectiveProfile(t)
		link, _ := catalog.EncodeSetupLink(t)
		m, _ := catalog.LookupMethod(t.Method)
		status := statuses[i]
		views = append(views, tunnelView{
			TunnelConfig: t, Family: string(m.Family), Legacy: m.Legacy, LegacyDirect: t.LegacyDirectL4(), LiveProfile: tunnel.LiveProfile(t), Status: status, Quota: tunnel.QuotaStatus(t), State: state(status),
			PendingPeerIdentity: !status.Up() && t.SupportsStreamTLS() && t.StreamTLS && !tunnel.IsPassivePeer(t) && t.StreamPin == "",
			SetupLink:           link, SetupCmd: catalog.OneLineInstallCommand(link), MikroTik: tunnel.MikroTik(t),
		})
	}
	// Use the same cumulative readings as the tunnel rows. Archived traffic
	// is already retired from those rows and must be added exactly once.
	totalRx, totalTx := st.ArchivedRx, st.ArchivedTx
	var recorded, count big.Int
	recorded.SetUint64(totalRx)
	recorded.Add(&recorded, count.SetUint64(totalTx))
	known := true
	for _, status := range statuses {
		totalRx += status.RxBytes
		totalTx += status.TxBytes
		if status.TrafficUsable {
			recorded.Add(&recorded, count.SetUint64(status.RxBytes))
			recorded.Add(&recorded, count.SetUint64(status.TxBytes))
		}
		known = known && status.TrafficKnown
	}
	var recordedBytes *string
	if known || recorded.Sign() > 0 {
		// A JSON number would round byte counts above 2^53 in the browser.
		decimal := recorded.String()
		recordedBytes = &decimal
	}
	now := time.Now()
	telemetry := s.currentTelemetry(views, now)
	minutes, _ := strconv.Atoi(r.URL.Query().Get("traffic"))
	s.trafficWindow(&telemetry, minutes, now)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    version.Version,
		"system":     s.sampler.Sample(),
		"csrf_token": s.csrfToken,
		"methods":    cachedMethodViews(),
		"tunnels":    views,
		"total_traffic": map[string]any{
			"recorded_bytes": recordedBytes,
			"partial":        !known,
			"rx_bytes":       totalRx,
			"tx_bytes":       totalTx,
			"archived_rx":    st.ArchivedRx,
			"archived_tx":    st.ArchivedTx,
		},
		"panel":     s.config().SafeView(),
		"telemetry": telemetry,
	})
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		catalog.TunnelConfig
		Reverse       *bool  `json:"reverse"`
		AddressFamily string `json:"address_family"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tunnel payload"})
		return
	}
	tc := req.TunnelConfig
	if req.Reverse != nil {
		tc.Reverse = *req.Reverse
		if !tc.Reverse && catalog.IsL4(tc.Method) && !tc.DirectL4 {
			writeError(w, 400, errors.New("Layer 4 requires Reverse mode"))
			return
		}
	}
	if err := setFormLocalIP(&tc, req.AddressFamily); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if tc.MTU == 0 && !tc.InterfaceLess() {
		if m, ok := catalog.LookupMethod(tc.Method); ok && !m.L4() {
			if underlay, detected := tunnel.DetectUnderlayMTU(tc.LocalIP, tc.RemoteIP); detected && underlay < 1500 {
				tc.MTU = tunnel.DefaultMTUForConfig(tc, m, underlay)
			}
		}
	}
	if tc.Role == "kharej" && strings.TrimSpace(tc.Token) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a kharej tunnel needs the iran server's secret token (or use Add from link)"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := tunnel.Create(st, &tc); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	s.applyAndRespond(w, tc)
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		catalog.TunnelConfig
		Reverse          *bool   `json:"reverse"`
		AddressFamily    string  `json:"address_family"`
		SendRealClientIP *bool   `json:"send_real_client_ip"`
		StreamTLS        *bool   `json:"stream_tls"`
		QUICObfuscate    *bool   `json:"quic_obfuscate"`
		QUICCongestion   *string `json:"quic_congestion"`
		FECMode          *string `json:"fec_mode"`
		FakeTCPHandshake *bool   `json:"faketcp_handshake"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tunnel payload"})
		return
	}
	tc := req.TunnelConfig
	if req.Reverse != nil {
		tc.Reverse = *req.Reverse
		if !tc.Reverse && catalog.IsL4(tc.Method) && !tc.DirectL4 {
			writeError(w, 400, errors.New("Layer 4 requires Reverse mode"))
			return
		}
	}
	tc.Name = name
	if req.AddressFamily != "" {
		if err := setFormLocalIP(&tc, req.AddressFamily); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	old, ok := st.Find(name)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	m, knownMethod := catalog.LookupMethod(tc.Method)
	// Older clients omit the path lists. An explicit empty array clears that side.
	if tc.LocalAlternates == nil {
		tc.LocalAlternates = old.LocalAlternates
	}
	if tc.RemoteAlternates == nil {
		tc.RemoteAlternates = old.RemoteAlternates
	}
	tc.SendRealClientIP = old.SendRealClientIP
	if req.SendRealClientIP != nil {
		tc.SendRealClientIP = *req.SendRealClientIP
	}
	if req.FECMode != nil {
		tc.FECMode = *req.FECMode
	} else if old.Method == m.Name && tc.SupportsAdaptiveFEC() {
		tc.FECMode = old.FECMode
	}
	if req.FakeTCPHandshake != nil {
		tc.FakeTCPHandshake = *req.FakeTCPHandshake
	} else if old.Method == m.Name && m.Name == "faketcp" {
		tc.FakeTCPHandshake = old.FakeTCPHandshake
	}
	if tc.FakeTCPRSTGuard == nil && old.Method == m.Name && m.Name == "faketcp" {
		tc.FakeTCPRSTGuard = old.FakeTCPRSTGuard
	}
	if req.StreamTLS == nil {
		// Older panels omit the opt-in and its settings when replacing a tunnel.
		tc.StreamTLS = old.StreamTLS
		if !m.RequiresPinnedTLS() {
			tc.StreamPadding, tc.StreamJitterMS, tc.StreamEdge = old.StreamPadding, old.StreamJitterMS, old.StreamEdge
		}
	} else {
		tc.StreamTLS = *req.StreamTLS
	}
	// Editing never replaces the paired listener's fingerprint. Import the listener's
	// setup link to pair again, or let Save prepare a local listener identity.
	tc.StreamPin = ""
	if knownMethod {
		if m.RequiresPinnedTLS() {
			tc.StreamTLS = true
		}
		if m.Name == catalog.MethodQUICDatagram {
			if req.QUICObfuscate != nil {
				tc.QUICObfuscate = *req.QUICObfuscate
			} else if old.Method == m.Name {
				tc.QUICObfuscate = old.QUICObfuscate
			}
			if req.QUICCongestion != nil {
				tc.QUICCongestion = *req.QUICCongestion
			} else if old.Method == m.Name {
				tc.QUICCongestion = old.QUICCongestion
			}
		} else if req.StreamTLS == nil && m.Name != "wss" && m.Name != "wssmux" {
			tc.StreamEdge = ""
		}
		if tc.StreamTLS && old.StreamTLS && !tunnel.IsPassivePeer(old) {
			// For a supported protected stream, Reverse and role determine the
			// listener. L4 defaults to Reverse unless explicitly marked DirectL4.
			reverse := tc.Reverse
			if m.L4() {
				reverse = !tc.DirectL4
			}
			if reverse != (tc.Role == "iran") {
				tc.StreamPin = old.StreamPin
			}
		}
	}
	if handled, err := tunnel.TryUpdateRealClientIP(st, &tc); handled {
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		s.respondLiveEdit(w, tc)
		return
	}
	if err := tunnel.Save(st, &tc); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	s.applyAndRespond(w, tc)
}

func (s *Server) handleSetPeer(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		RemoteIP string `json:"remote_ip"`
		ApplyAll bool   `json:"apply_all"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid peer IP payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	existing, ok := st.Find(name)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	var updated []catalog.TunnelConfig
	oldIP := existing.RemoteIP
	if req.ApplyAll && tunnel.IsConcreteIP(oldIP) {
		updated, err = tunnel.UpdatePeerMatching(st, oldIP, req.RemoteIP, existing.Role)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	} else {
		tc, prev, err := tunnel.UpdatePeer(st, name, req.RemoteIP)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		oldIP = prev
		updated = []catalog.TunnelConfig{tc}
	}

	var primary catalog.TunnelConfig
	names := make([]string, 0, len(updated))
	var applyErrs []string
	for _, tc := range updated {
		names = append(names, tc.Name)
		if tc.Name == name {
			primary = tc
		}
		if err := tunnel.Apply(tc); err != nil {
			applyErrs = append(applyErrs, tc.Name+": "+err.Error())
		}
	}
	if primary.Name == "" && len(updated) > 0 {
		primary = updated[0]
	}
	link, _ := catalog.EncodeSetupLink(primary)
	resp := map[string]any{
		"ok":         len(applyErrs) == 0,
		"name":       primary.Name,
		"role":       primary.Role,
		"old_ip":     oldIP,
		"remote_ip":  primary.RemoteIP,
		"updated":    names,
		"token":      primary.Token,
		"setup_link": link,
		"setup_cmd":  catalog.OneLineInstallCommand(link),
		"mikrotik":   tunnel.MikroTik(primary),
	}
	if len(applyErrs) > 0 {
		resp["error"] = strings.Join(applyErrs, "; ")
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Link  string `json:"link"`
		Name  string `json:"name"`
		Index int    `json:"index"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	tc, err := catalog.DecodeSetupLink(req.Link)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Name != "" {
		tc.Name = req.Name
	}
	if req.Index > 0 {
		if req.Index > tunnel.MaxIndex {
			writeError(w, http.StatusBadRequest, fmt.Errorf("index must be 1-%d", tunnel.MaxIndex))
			return
		}
		tunnel.ReassignIndex(&tc, req.Index)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	live, err := tunnel.ImportForApply(st, &tc)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if live {
		s.respondLiveEdit(w, tc)
		return
	}
	s.applyAndRespond(w, tc)
}

func (s *Server) respondLiveEdit(w http.ResponseWriter, tc catalog.TunnelConfig) {
	resp := savedTunnelResponse(tc)
	resp["live_edit"] = true
	writeJSON(w, http.StatusOK, resp)
}

// applyAndRespond starts a saved tunnel. A start failure is reported but the
// tunnel stays saved so it can be fixed and restarted.
func (s *Server) applyAndRespond(w http.ResponseWriter, tc catalog.TunnelConfig) {
	writeJSON(w, http.StatusOK, s.startTunnel(tc))
}

func savedTunnelResponse(tc catalog.TunnelConfig) map[string]any {
	link, _ := catalog.EncodeSetupLink(tc)
	resp := map[string]any{"ok": true, "name": tc.Name, "setup_link": link, "setup_cmd": catalog.OneLineInstallCommand(link), "token": tc.Token, "mikrotik": tunnel.MikroTik(tc)}
	if tc.StreamTLS && tunnel.IsPassivePeer(tc) {
		resp["stream_listener"] = true
	}
	return resp
}

func (s *Server) startTunnel(tc catalog.TunnelConfig) map[string]any {
	resp := savedTunnelResponse(tc)
	if err := tunnel.Apply(tc); err != nil {
		resp["ok"] = false
		if errors.Is(err, tunnel.ErrStreamPeerIdentityRequired) {
			resp["pending_peer_identity"] = true
			resp["error"] = err.Error()
		} else {
			resp["error"] = "saved, but starting failed: " + err.Error()
		}
	}
	return resp
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := tunnel.Remove(st, r.PathValue("name")); err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	name := r.PathValue("name")
	tc, ok := st.Find(name)
	switch {
	case ok:
		s.restartTunnels(w, []catalog.TunnelConfig{tc})
	case name == "all": // panels before 0.4 restart everything through this name
		s.restartTunnels(w, st.Tunnels)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
	}
}

func (s *Server) handleOptimize(w http.ResponseWriter, r *http.Request) {
	if err := tunnel.Optimize(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

const (
	maxLoginEntries = 4096
	loginPruneAt    = 256
)

type failure struct {
	count    int
	until    time.Time
	lastSeen time.Time
}

// loginLimiter blocks an IP for loginLockout after loginFailures wrong codes.
type loginLimiter struct {
	mu    sync.Mutex
	fails map[string]*failure
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for k, f := range l.fails {
		if (!f.until.IsZero() && !now.Before(f.until)) || (f.until.IsZero() && now.Sub(f.lastSeen) >= loginLockout) {
			delete(l.fails, k)
		}
	}
}

func (l *loginLimiter) blocked(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.fails[ip]
	if !ok {
		return 0
	}
	now := time.Now()
	if now.Before(f.until) {
		return f.until.Sub(now)
	}
	if f.count == 0 && !f.until.IsZero() {
		delete(l.fails, ip)
	}
	return 0
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	f, ok := l.fails[ip]
	if !ok {
		if len(l.fails) >= loginPruneAt {
			l.pruneLocked(now)
		}
		if len(l.fails) >= maxLoginEntries {
			var oldestKey string
			var oldestTime time.Time
			for key, entry := range l.fails {
				if oldestKey == "" || entry.lastSeen.Before(oldestTime) {
					oldestKey, oldestTime = key, entry.lastSeen
				}
			}
			if oldestKey != "" {
				delete(l.fails, oldestKey)
			}
		}
		f = &failure{}
		l.fails[ip] = f
	}
	f.lastSeen = now
	f.count++
	if f.count >= loginFailures {
		f.count = 0
		f.until = now.Add(loginLockout)
	}
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}
