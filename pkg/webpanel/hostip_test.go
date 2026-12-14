package webpanel

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/hostip"
)

func answer(body string, hits *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		_, _ = w.Write([]byte(body))
	}))
}

func withServices(t *testing.T, urls ...string) {
	t.Helper()
	old := hostip.Services4
	hostip.Services4 = urls
	hostip.ResetCache()
	t.Cleanup(func() { hostip.Services4 = old; hostip.ResetCache() })
}

func TestDetectHostIPFallsBackPastBadAnswers(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer broken.Close()
	junk := answer("not an address", nil)
	defer junk.Close()
	v6 := answer("2001:db8::1", nil)
	defer v6.Close()
	good := answer("203.0.113.7\n", nil)
	defer good.Close()

	withServices(t, broken.URL, junk.URL, v6.URL, good.URL)
	if got := publicIPv4(); got != "203.0.113.7" {
		t.Fatalf("publicIPv4() = %q, want 203.0.113.7", got)
	}
}

func TestDetectHostIPCachesTheAnswer(t *testing.T) {
	var hits atomic.Int32
	srv := answer("198.51.100.9", &hits)
	defer srv.Close()

	withServices(t, srv.URL)
	for i := 0; i < 3; i++ {
		if got := publicIPv4(); got != "198.51.100.9" {
			t.Fatalf("call %d: %q", i, got)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("service asked %d times, want 1 (answer is cached)", n)
	}
}

func TestDetectHostIPEmptyWhenAllFailAndWaitsBeforeRetry(t *testing.T) {
	var hits atomic.Int32
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer broken.Close()

	withServices(t, broken.URL)
	for i := 0; i < 3; i++ {
		if got := publicIPv4(); got != "" {
			t.Fatalf("publicIPv4() = %q, want empty", got)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("service asked %d times after a failure, want 1 until ipRetryAfter", n)
	}
}

func TestTunnelDevicesAndBridgesAreNotOffered(t *testing.T) {
	up := net.FlagUp | net.FlagBroadcast
	for _, c := range []struct {
		ifc  net.Interface
		want bool
	}{
		{net.Interface{Name: "eth0", Flags: up}, true},
		{net.Interface{Name: "ens3", Flags: up}, true},
		{net.Interface{Name: "br0", Flags: up}, true},
		{net.Interface{Name: "eth1", Flags: net.FlagBroadcast}, false},
		{net.Interface{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}, false},
		{net.Interface{Name: "ct-ir-443", Flags: up}, false},
		{net.Interface{Name: "wg0", Flags: net.FlagUp | net.FlagPointToPoint}, false},
		{net.Interface{Name: "docker0", Flags: up}, false},
		{net.Interface{Name: "br-1a2b3c", Flags: up}, false},
		{net.Interface{Name: "veth12ab", Flags: up}, false},
	} {
		if got := usableForTunnels(c.ifc); got != c.want {
			t.Errorf("usableForTunnels(%s) = %v, want %v", c.ifc.Name, got, c.want)
		}
	}
}

func TestDefaultLocalIPPrefersPublicForL4BehindNAT(t *testing.T) {
	srv := answer("203.0.113.42", nil)
	defer srv.Close()
	withServices(t, srv.URL)

	loc := localIPv4()
	ip := net.ParseIP(loc)
	if ip != nil && !ip.IsPrivate() {
		t.Skipf("host local IP %s is already public", loc)
	}
	gotL4 := defaultLocalIP(catalog.TunnelConfig{Role: "iran", Method: "tcp", Reverse: true})
	if gotL4 != "203.0.113.42" {
		t.Fatalf("defaultLocalIP(tcp) = %q, want 203.0.113.42", gotL4)
	}
	gotDirectL3 := defaultLocalIP(catalog.TunnelConfig{Role: "iran", Method: "gre"})
	if gotDirectL3 != loc {
		t.Fatalf("defaultLocalIP(direct gre) = %q, want local %q", gotDirectL3, loc)
	}
}

func TestFormAddressFamily(t *testing.T) {
	for _, tc := range []struct {
		ip, family string
		wantError  bool
	}{
		{"2001:db8::10", "6", false},
		{"192.0.2.10", "4", false},
		{"2001:db8::10", "", false},
		{"2001:db8::10", "4", true},
		{"192.0.2.10", "6", true},
		{"192.0.2.10", "other", true},
	} {
		cfg := catalog.TunnelConfig{LocalIP: tc.ip}
		if err := setFormLocalIP(&cfg, tc.family); (err != nil) != tc.wantError {
			t.Errorf("IP %q family %q: error %v, want error %t", tc.ip, tc.family, err, tc.wantError)
		}
	}
}

func TestMTURecommendationUsesOuterIPFamily(t *testing.T) {
	var server Server
	estimate := func(local string) (mtu, floor int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/mtu?method=gre&local_ip="+local, nil)
		rec := httptest.NewRecorder()
		server.handleMTU(rec, req)
		var body struct {
			MTU   int `json:"tunnel_mtu"`
			Floor int `json:"floor"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("MTU response %d: %s (%v)", rec.Code, rec.Body.String(), err)
		}
		return body.MTU, body.Floor
	}
	ipv4, floor4 := estimate("192.0.2.10")
	ipv6, floor6 := estimate("2001:db8::10")
	if ipv4-ipv6 != 20 || floor4 != 576 || floor6 != floor4 {
		t.Fatalf("IPv4 MTU/floor = %d/%d, IPv6 = %d/%d; want 20-byte difference and unchanged floor", ipv4, floor4, ipv6, floor6)
	}
}
