package webpanel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/notify"
)

type telegramView struct {
	Token                string        `json:"token"`
	ChatID               string        `json:"chat_id"`
	Admins               []int64       `json:"admins"`
	MiniAppURL           string        `json:"mini_app_url"`
	ResolvedMiniAppURL   string        `json:"resolved_mini_app_url"`
	ResolvedMiniAppHTTPS bool          `json:"resolved_mini_app_https"`
	AutoBackupHours      int           `json:"auto_backup_hours"`
	Down                 bool          `json:"down"`
	Failover             bool          `json:"failover"`
	Restart              bool          `json:"restart"`
	Daily                bool          `json:"daily"`
	DailyAt              string        `json:"daily_at"`
	Lang                 string        `json:"lang"`
	Iran                 bool          `json:"iran"`
	Status               notify.Status `json:"status"`
}

func (s *Server) telegramView() (telegramView, error) {
	c, err := notify.LoadConfig()
	admins := c.AdminIDs()
	if admins == nil {
		admins = []int64{}
	}
	resolvedURL, resolvedHTTPS := notify.ResolvePanelURL(s.storeDir, c)
	v := telegramView{
		Token: c.MaskedToken(), ChatID: c.ChatID, Admins: admins,
		MiniAppURL: c.MiniAppURL, ResolvedMiniAppURL: resolvedURL, ResolvedMiniAppHTTPS: resolvedHTTPS,
		AutoBackupHours: c.AutoBackupHours,
		Down:            c.Down, Failover: c.Failover,
		Restart: c.Restart, Daily: c.Daily, DailyAt: c.DailyAt, Lang: c.Lang,
		Status: notify.ReadStatus(),
	}
	if st, serr := s.store(); serr == nil {
		v.Iran = notify.IranServer(st)
	}
	return v, err
}

func (s *Server) handleTelegram(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var in struct {
			Token           string   `json:"token"`
			ChatID          string   `json:"chat_id"`
			Admins          *[]int64 `json:"admins"`
			MiniAppURL      *string  `json:"mini_app_url"`
			AutoBackupHours *int     `json:"auto_backup_hours"`
			Down            bool     `json:"down"`
			Failover        bool     `json:"failover"`
			Restart         bool     `json:"restart"`
			Daily           bool     `json:"daily"`
			DailyAt         string   `json:"daily_at"`
			Lang            string   `json:"lang"`
			Remove          bool     `json:"remove"`
		}
		if err := decodeJSON(r, &in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		c, _ := notify.LoadConfig()
		if in.Remove {
			c.Token, c.ChatID, c.Admins, c.MiniAppURL, c.AutoBackupHours = "", "", nil, "", 0
		} else {
			if in.Token != "" {
				c.Token = in.Token
			}
			c.ChatID, c.DailyAt = in.ChatID, in.DailyAt
			if in.Admins != nil {
				c.Admins = *in.Admins
			}
			if in.MiniAppURL != nil {
				c.MiniAppURL = *in.MiniAppURL
			}
			if in.AutoBackupHours != nil {
				c.AutoBackupHours = *in.AutoBackupHours
			}
			if lang := strings.ToLower(strings.TrimSpace(in.Lang)); lang != "" {
				c.Lang = lang
			}
			c.Down, c.Failover, c.Restart, c.Daily = in.Down, in.Failover, in.Restart, in.Daily
		}
		if err := notify.SaveConfig(c); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	v, err := s.telegramView()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleTelegramTest(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := notify.SendTest(ctx, s.storeDir)
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusBadRequest, errors.New("save a bot token and a chat ID first"))
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"sent": true})
}

const (
	tgSessionPrefix      = "tg."
	tgExpiredLinkMessage = "Telegram login link expired or invalid — tap Refresh in the bot."
	maxTelegramSessions  = 4096
)

type tgSessionStore struct {
	mu       sync.Mutex
	nowFn    func() time.Time
	sessions map[string]time.Time
}

func (st *tgSessionStore) now() time.Time {
	st.mu.Lock()
	fn := st.nowFn
	st.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func (st *tgSessionStore) setNow(fn func() time.Time) {
	st.mu.Lock()
	st.nowFn = fn
	st.mu.Unlock()
}

func (st *tgSessionStore) purgeLocked(now time.Time) {
	for k, exp := range st.sessions {
		if !now.Before(exp) {
			delete(st.sessions, k)
		}
	}
}

func tgSessionDigest(val string) string {
	sum := sha256.Sum256([]byte(val))
	return hex.EncodeToString(sum[:])
}

func (st *tgSessionStore) register(cookieVal string, exp time.Time, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.purgeLocked(now)
	if st.sessions == nil {
		st.sessions = make(map[string]time.Time)
	}
	if len(st.sessions) >= maxTelegramSessions {
		var oldestKey string
		var oldestExp time.Time
		for k, e := range st.sessions {
			if oldestKey == "" || e.Before(oldestExp) {
				oldestKey, oldestExp = k, e
			}
		}
		if oldestKey != "" {
			delete(st.sessions, oldestKey)
		}
	}
	st.sessions[tgSessionDigest(cookieVal)] = exp
}

func (st *tgSessionStore) active(cookieVal string, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.purgeLocked(now)
	exp, ok := st.sessions[tgSessionDigest(cookieVal)]
	return ok && now.Before(exp)
}

func (st *tgSessionStore) clearAll() {
	st.mu.Lock()
	st.sessions = nil
	st.mu.Unlock()
}

func (st *tgSessionStore) count() int {
	now := st.now()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.purgeLocked(now)
	return len(st.sessions)
}

func (s *Server) newTelegramSession(code string, exp, now time.Time) string {
	var nonceBuf [8]byte
	_, _ = rand.Read(nonceBuf[:])
	nonce := hex.EncodeToString(nonceBuf[:])
	expiry := strconv.FormatInt(exp.Unix(), 10)
	val := tgSessionPrefix + expiry + "." + nonce + "." + s.sign(code+"|tg|"+expiry+"|"+nonce)
	s.tgSessions.register(val, exp, now)
	return val
}

func (s *Server) validTelegramSession(value, code string, now time.Time) bool {
	rest, ok := strings.CutPrefix(value, tgSessionPrefix)
	if !ok {
		return false
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return false
	}
	expiry, nonce, signature := parts[0], parts[1], parts[2]
	n, err := strconv.ParseInt(expiry, 10, 64)
	nowUnix := now.Unix()
	maxSec := int64(notify.DefaultPanelTokenTTL.Seconds())
	if err != nil || n <= nowUnix || n > nowUnix+maxSec {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(signature), []byte(s.sign(code+"|tg|"+expiry+"|"+nonce))) != 1 {
		return false
	}
	return s.tgSessions.active(value, now)
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request, cfg PanelConfig) {
	http.SetCookie(w, &http.Cookie{
		Name:     panelCookieName(r, cfg.BasePath),
		Path:     cfg.BasePath + "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}

func (s *Server) issueTelegramSessionCookie(w http.ResponseWriter, r *http.Request, cfg PanelConfig, code, authMode string, linkExp time.Time) {
	now := s.tgSessions.now()
	https := isHTTPS(r)
	if authMode == "telegram-link" {
		dur := cfg.sessionDuration()
		exp := now.Add(dur)
		if !linkExp.IsZero() && linkExp.Before(exp) {
			exp = linkExp
		}
		maxExp := now.Add(notify.DefaultPanelTokenTTL)
		if exp.After(maxExp) {
			exp = maxExp
		}
		remaining := int(exp.Sub(now).Seconds())
		if remaining <= 0 && exp.After(now) {
			remaining = 1
		}
		http.SetCookie(w, &http.Cookie{
			Name:     panelCookieName(r, cfg.BasePath),
			Value:    s.newTelegramSession(code, exp, now),
			Path:     cfg.BasePath + "/",
			HttpOnly: true,
			Secure:   https,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   remaining,
		})
		return
	}
	sameSite := http.SameSiteStrictMode
	if https {
		// Telegram Web / Desktop embeds Mini Apps in a cross-site iframe,
		// where Secure + SameSite=None is required for session cookies.
		// All mutating API routes remain protected by X-CSRF-Token + Origin.
		sameSite = http.SameSiteNoneMode
	}
	dur := cfg.sessionDuration()
	expiry := strconv.FormatInt(now.Add(dur).Unix(), 10)
	val := expiry + "." + s.sign(code+"|"+expiry)
	http.SetCookie(w, &http.Cookie{
		Name:     panelCookieName(r, cfg.BasePath),
		Value:    val,
		Path:     cfg.BasePath + "/",
		HttpOnly: true,
		Secure:   https,
		SameSite: sameSite,
		MaxAge:   int(dur.Seconds()),
	})
}

func (s *Server) writeExpiredTelegramLink(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": tgExpiredLinkMessage})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = fmt.Fprintf(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Link Expired</title></head><body><h1>401 Unauthorized</h1><p>%s</p></body></html>", tgExpiredLinkMessage)
}

func (s *Server) handleTelegramTokenQuery(w http.ResponseWriter, r *http.Request) bool {
	cfg := s.config()
	ip := limiterKey(clientIP(r))
	if wait := s.limiter.blocked(ip); wait > 0 {
		s.clearSessionCookie(w, r, cfg)
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("too many attempts, try again in %d s", int(wait.Seconds())+1)})
		return false
	}
	tok := strings.TrimSpace(r.URL.Query().Get("tg_token"))
	tgCfg, err := notify.LoadConfig()
	if err != nil || !tgCfg.Configured() {
		s.limiter.fail(ip)
		s.clearSessionCookie(w, r, cfg)
		s.writeExpiredTelegramLink(w, r)
		return false
	}
	_, linkExp, err := notify.VerifyPanelLoginTokenDetails(tok, tgCfg.Token, tgCfg.AdminIDs(), s.tgSessions.now())
	if err != nil {
		s.limiter.fail(ip)
		s.clearSessionCookie(w, r, cfg)
		s.writeExpiredTelegramLink(w, r)
		return false
	}
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return false
	}
	s.limiter.reset(ip)
	s.issueTelegramSessionCookie(w, r, cfg, st.PanelCode, "telegram-link", linkExp)
	return true
}
