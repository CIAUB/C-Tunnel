package webpanel

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/conntest"
	"ctunnel/pkg/speedtest"
	"ctunnel/pkg/tunnel"
)

var (
	runMethodTest     = conntest.Run
	runMethodTestOnly = conntest.RunOnly
)

type testDeployment struct {
	Owner    string
	Expires  time.Time
	Config   catalog.TunnelConfig
	Result   conntest.Result
	Created  bool
	Response map[string]any
}

type methodTestRequest struct {
	Link        string   `json:"link"`
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	Method      string   `json:"method,omitempty"`
	SNI         string   `json:"sni,omitempty"`
	StreamTLS   bool     `json:"stream_tls,omitempty"`
	StreamPin   string   `json:"stream_pin,omitempty"`
	EchoAddr    string   `json:"echo_addr,omitempty"`
	EchoUDPAddr string   `json:"echo_udp_addr,omitempty"`
	Role        string   `json:"role"`
	LocalIP     string   `json:"local_ip"`
	Token       string   `json:"token"`
	Ports       []string `json:"ports"`
	Mode        string   `json:"mode,omitempty"`
	Methods     []string `json:"methods,omitempty"`
}

func resolveTestMethods(req methodTestRequest) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "", "all", "1":
		if len(req.Methods) == 0 {
			return nil, nil
		}
		if err := conntest.CheckOnly(req.Methods); err != nil {
			return nil, err
		}
		return req.Methods, nil
	case "custom", "select", "3":
		if len(req.Methods) == 0 {
			return nil, errors.New("select at least one method to test")
		}
		if err := conntest.CheckOnly(req.Methods); err != nil {
			return nil, err
		}
		return req.Methods, nil
	default:
		return nil, errors.New("invalid test mode")
	}
}

// chooseBest uses only successful measured rows, penalizing latency and jitter.
// A TCP baseline or a family-level suggestion is never turned into a GRE result.
func chooseBest(rows []conntest.Result) (conntest.Result, bool) {
	return chooseBestMode(rows, "")
}

func (req methodTestRequest) deployment(result conntest.Result, localIP, remoteIP string) catalog.TunnelConfig {
	tc := catalog.TunnelConfig{
		Role: req.Role, Method: strings.TrimPrefix(strings.TrimPrefix(result.Method, "frp+"), "rev+"),
		Reverse: result.Mode == "REVERSE", Profile: catalog.ProfileEco,
		LocalIP: localIP, RemoteIP: remoteIP, Token: req.Token,
	}
	if tc.Role == "iran" {
		tc.Ports = req.Ports
	}
	return tc
}

func chooseBestMode(rows []conntest.Result, mode string) (conntest.Result, bool) {
	var best conntest.Result
	bestScore := -1.0
	for _, r := range rows {
		if mode != "" && r.Mode != mode {
			continue
		}
		if r.Status() != "ok" || r.Sent < conntest.Probes || r.Received != r.Sent || r.DownMbps <= 0 || r.UpMbps <= 0 {
			continue
		}
		if !r.Valid() || r.Phase != "" || (r.Mode != "REVERSE" && r.Mode != "DIRECT") {
			continue
		}
		score := r.Total() / (1 + (r.RTTms+r.JitterMs)/20)
		if math.IsNaN(score) || math.IsInf(score, 0) || score <= 0 {
			continue
		}
		if score > bestScore || (score == bestScore && r.RTTms < best.RTTms) {
			best, bestScore = r, score
		}
	}
	return best, bestScore >= 0
}

func (s *Server) handleLinkTest(w http.ResponseWriter, r *http.Request) {
	var req methodTestRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	// Capture the authenticated cookie before a long-running test: panel settings
	// may change the cookie namespace while measurement is in flight.
	cookie, err := s.session(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session changed; log in again"})
		return
	}
	select {
	case s.testSlot <- struct{}{}:
		defer func() { <-s.testSlot }()
	default:
		writeError(w, 429, errors.New("a connection test is already running"))
		return
	}
	if req.Link == "" {
		if strings.TrimSpace(req.Method) != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
			defer cancel()
			vr := runVerifyEndpoint(ctx, conntest.VerifySpec{
				Method:      req.Method,
				Host:        strings.TrimSpace(req.Host),
				Port:        req.Port,
				Token:       req.Token,
				SNI:         req.SNI,
				StreamTLS:   req.StreamTLS,
				StreamPin:   req.StreamPin,
				EchoAddr:    req.EchoAddr,
				EchoUDPAddr: req.EchoUDPAddr,
				Timeout:     8 * time.Second,
			})
			writeJSON(w, 200, map[string]any{
				"ok":                   vr.OK,
				"connected":            vr.Connected,
				"stage":                vr.Stage,
				"reason":               vr.Reason,
				"rtt_ms":               vr.RTTms,
				"throughput_mbps":      vr.ThroughputMbps,
				"bytes_verified":       vr.BytesVerified,
				"verify":               vr,
				"deployment_available": false,
			})
			return
		}
		// Preserve the legacy baseline API, without claiming a protocol was measured.
		ip := net.ParseIP(strings.TrimSpace(req.Host))
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			writeError(w, 400, errors.New("enter a unicast IP address or a method-test link"))
			return
		}
		if req.Port < 1 || req.Port > 65535 {
			req.Port = speedtest.DefaultSpeedPort
		}
		ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		res := speedtest.Run(ctx, net.JoinHostPort(ip.String(), strconv.Itoa(req.Port)), 12)
		stage, reason, connected := "ok", "", true
		if res.LossPct >= 100 {
			stage, reason, connected = "dial", res.Reason, false
		} else if res.SpeedError != "" || res.DownloadMbps <= 0 || res.UploadMbps <= 0 {
			stage, reason, connected = "handshake", res.Reason, false
		}
		writeJSON(w, 200, map[string]any{
			"result":               res,
			"text":                 speedtest.Format(res),
			"stage":                stage,
			"reason":               reason,
			"rtt_ms":               res.AvgMs,
			"throughput_mbps":      res.DownloadMbps + res.UploadMbps,
			"bytes_verified":       int64(0),
			"connected":            connected,
			"deployment_available": false,
		})
		return
	}
	link, err := conntest.DecodeLink(req.Link)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	if req.Role != "iran" && req.Role != "kharej" {
		writeError(w, 400, errors.New("select this server's deployment role"))
		return
	}
	if req.LocalIP != "" && net.ParseIP(req.LocalIP) == nil {
		writeError(w, 400, errors.New("invalid local IP"))
		return
	}
	only, err := resolveTestMethods(req)
	if err != nil {
		writeError(w, 400, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var rows []conntest.Result
	if len(only) > 0 {
		rows, err = runMethodTestOnly(ctx, link, nil, only)
	} else {
		rows, err = runMethodTest(ctx, link, nil)
	}
	if err != nil {
		writeError(w, 502, err)
		return
	}
	best, ok := chooseBest(rows)
	sum := summarizeResults(rows, best, ok, "")
	res := map[string]any{
		"rows":                 rows,
		"text":                 conntest.Verdict(link.Host, rows),
		"stage":                sum.Stage,
		"reason":               sum.Reason,
		"rtt_ms":               sum.RTTms,
		"throughput_mbps":      sum.ThroughputMbps,
		"bytes_verified":       sum.BytesVerified,
		"connected":            sum.Connected,
		"deployment_available": false,
	}
	if ok {
		id, e := randomID()
		if e != nil {
			writeError(w, 500, e)
			return
		}
		tc := req.deployment(best, req.LocalIP, link.Host)
		s.mu.Lock()
		for key, t := range s.tests {
			if time.Now().After(t.Expires) {
				delete(s.tests, key)
			}
		}
		if len(s.tests) >= 8 {
			s.mu.Unlock()
			writeError(w, 429, errors.New("too many pending deployments; retry after the test expiry"))
			return
		}
		s.tests[id] = &testDeployment{Owner: cookie.Value, Expires: time.Now().Add(10 * time.Minute), Config: tc, Result: best}
		s.mu.Unlock()
		res["test_id"], res["best"], res["deployment_available"] = id, best, true
	}
	writeJSON(w, 200, res)
}

func (s *Server) handleDeployBest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TestID string `json:"test_id"`
		Token  string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	cookie, err := s.session(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session changed; log in again"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	test, ok := s.tests[req.TestID]
	if !ok || test.Owner != cookie.Value || time.Now().After(test.Expires) {
		writeError(w, 404, errors.New("test expired or unavailable; run the method test again"))
		return
	}
	if test.Created {
		writeJSON(w, 200, test.Response)
		return
	}

	tc := test.Config
	if strings.TrimSpace(req.Token) != "" {
		tc.Token = strings.TrimSpace(req.Token)
	}
	if tc.Role == "kharej" && strings.TrimSpace(tc.Token) == "" {
		writeError(w, 400, errors.New("enter the Iran tunnel secret before deploying on Kharej"))
		return
	}
	if strings.TrimSpace(tc.LocalIP) == "" {
		tc.LocalIP = defaultLocalIP(tc)
	}
	st, err := s.store()
	if err != nil {
		writeError(w, 500, err)
		return
	}
	if err = tunnel.Create(st, &tc); err != nil {
		writeError(w, 400, err)
		return
	}
	// Mark saved before Apply: a client retry must never create a duplicate tunnel.
	test.Config, test.Created = tc, true
	test.Response = s.startTunnel(tc)
	writeJSON(w, 200, test.Response)
}
