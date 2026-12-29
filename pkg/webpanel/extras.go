package webpanel

import (
	"net/http"
	"reflect"
	"time"

	"ctunnel/pkg/localproxy"
	"ctunnel/pkg/schedule"
)

// What the Auto Refresh and Built-in Proxy cards change on the machine.
// ctunnel-local and the tests replace them.
var (
	AutoRefreshHours    = schedule.AutoRefreshHours
	SetAutoRefresh      = schedule.SetAutoRefresh
	AutoRefreshSchedule func() (int, int, int)
	SetAutoRefreshAt    func(hours, hour, minute int) error
	ProxyLoad           = localproxy.Load
	ProxyEnable         = localproxy.EnableService
	ProxyDisable        = localproxy.DisableService
	ProxyRunning        = localproxy.Running
)

const maxAutoRefreshHours = 30 * 24

type autoRefreshView struct {
	Hours  int        `json:"hours"`
	Hour   int        `json:"hour"`
	Minute int        `json:"minute"`
	Next   *time.Time `json:"next"`
	Now    time.Time  `json:"now"`
}

func currentAutoRefresh() (hours, hour, minute int) {
	if AutoRefreshSchedule != nil {
		return AutoRefreshSchedule()
	}
	if reflect.ValueOf(AutoRefreshHours).Pointer() == reflect.ValueOf(schedule.AutoRefreshHours).Pointer() {
		return schedule.AutoRefreshSchedule()
	}
	return AutoRefreshHours(), 0, 0
}

func applyAutoRefresh(hours, hour, minute int) error {
	if SetAutoRefreshAt != nil {
		return SetAutoRefreshAt(hours, hour, minute)
	}
	if reflect.ValueOf(SetAutoRefresh).Pointer() == reflect.ValueOf(schedule.SetAutoRefresh).Pointer() {
		return schedule.SetAutoRefreshAt(hours, hour, minute)
	}
	return SetAutoRefresh(hours)
}

func autoRefreshState() autoRefreshView {
	now := time.Now()
	hours, hour, minute := currentAutoRefresh()
	v := autoRefreshView{Hours: hours, Hour: hour, Minute: minute, Now: now}
	if next := schedule.NextRunAt(v.Hours, v.Hour, v.Minute, now); !next.IsZero() {
		v.Next = &next
	}
	return v
}

// handleAutoRefresh reads or sets how often every tunnel is restarted (0 = off)
// and the anchor hour/minute on the server clock.
// It is the same cron line as Manage → Auto Refresh in the terminal menu.
func (s *Server) handleAutoRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var in struct {
			Hours  int  `json:"hours"`
			Hour   *int `json:"hour"`
			Minute *int `json:"minute"`
		}
		if err := decodeJSON(r, &in); err != nil || in.Hours < 0 || in.Hours > maxAutoRefreshHours {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hours must be 0 (off) to 720"})
			return
		}
		s.mu.Lock()
		_, curHour, curMinute := currentAutoRefresh()
		hour, minute := curHour, curMinute
		if in.Hour != nil {
			hour = *in.Hour
		}
		if in.Minute != nil {
			minute = *in.Minute
		}
		if hour < 0 || hour > 23 || minute < 0 || minute > 59 {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hour must be 0-23 and minute must be 0-59"})
			return
		}
		err := applyAutoRefresh(schedule.EffectiveHours(in.Hours), hour, minute)
		s.mu.Unlock()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, autoRefreshState())
}

type proxyView struct {
	Enabled     bool                 `json:"enabled"`
	Running     bool                 `json:"running"`
	Type        localproxy.Kind      `json:"type"`
	Port        int                  `json:"port"`
	BindScope   localproxy.BindScope `json:"bind_scope"`
	Username    string               `json:"username"`
	HasPassword bool                 `json:"has_password"`
}

func proxyState() proxyView {
	c := ProxyLoad()
	return proxyView{
		Enabled:     c.Enabled,
		Running:     c.Enabled && ProxyRunning(),
		Type:        c.Type,
		Port:        c.Port,
		BindScope:   c.EffectiveBindScope(),
		Username:    c.Username,
		HasPassword: c.Password != "",
	}
}

// handleProxy reads or changes the built-in SOCKS5/HTTP proxy. The password is
// never sent back. A save without a scope preserves the stored scope, and an
// empty password preserves the stored password for the same username.
func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.mu.Lock()
		view := proxyState()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, view)
		return
	}
	var in struct {
		Enabled   *bool                 `json:"enabled"`
		Type      localproxy.Kind       `json:"type"`
		Port      int                   `json:"port"`
		BindScope *localproxy.BindScope `json:"bind_scope"`
		Username  string                `json:"username"`
		Password  string                `json:"password"`
	}
	if err := decodeJSON(r, &in); err != nil || in.Enabled == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !*in.Enabled {
		if err := ProxyDisable(); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, proxyState())
		return
	}
	old := ProxyLoad()
	c := localproxy.Config{
		Enabled: true, Type: in.Type, Port: in.Port, BindScope: old.EffectiveBindScope(),
		Username: in.Username, Password: in.Password,
	}
	if in.BindScope != nil {
		if *in.BindScope == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bind_scope must be loopback or tunnel"})
			return
		}
		c.BindScope = *in.BindScope
	}
	if c.Password == "" && c.Username != "" && c.Username == old.Username {
		c.Password = old.Password
	}
	if err := c.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := ProxyEnable(c); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, proxyState())
}
