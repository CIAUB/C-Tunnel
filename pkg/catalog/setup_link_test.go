package catalog

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func legacySetup(t *testing.T, data any) string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return "ctunnel://" + base64.RawURLEncoding.EncodeToString(raw)
}

func TestCompactSetupProtocols(t *testing.T) {
	for _, name := range []string{"ws", "wsmux", "wss", "wssmux", "game-kcp", MethodAtlas, MethodHelios, MethodQUICDatagram, MethodFakeTCP} {
		t.Run(name, func(t *testing.T) {
			tc := TunnelConfig{Name: "demo", Role: "iran", Method: name, Index: 1, LocalIP: "192.0.2.1", RemoteIP: "198.51.100.2", Port: 443, MTU: 1420, Token: GenerateToken(), Reverse: true, Profile: ProfileEco, Ports: []string{"8443", "8080=80"}}
			want := PeerConfig(tc)
			var old any = want
			if name == MethodAtlas || name == MethodHelios || name == MethodQUICDatagram {
				tc.StreamPin = GenerateToken()
				want.StreamTLS, want.StreamPin = true, tc.StreamPin
				old = map[string]TunnelConfig{"stream_v1": want}
			}
			legacy := legacySetup(t, old)
			link, err := EncodeSetupLink(tc)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("legacy %d, compact %d", len(legacy), len(link))
			if !ValidSetupLink(link) || !strings.HasPrefix(link, "ctunnel://v1_") || len(link)*100 > len(legacy)*70 {
				t.Fatal("expected a shell-safe link at least 30% shorter")
			}
			for _, s := range []string{legacy, link} {
				peer, err := DecodeSetupLink("  '" + s + "'\n")
				if err != nil || !reflect.DeepEqual(peer, want) {
					t.Fatalf("peer did not round trip: %v", err)
				}
			}
		})
	}
}

func TestLegacySetupEnvelopes(t *testing.T) {
	for _, key := range []string{"multipath_v1", "transport_v1", "transport_v2"} {
		tc := TunnelConfig{Name: "demo", Method: "tcp", Role: "kharej", Profile: ProfileEco, Token: GenerateToken(), Reverse: true}
		switch key {
		case "multipath_v1":
			tc.RemoteAlternates = []string{"192.0.2.2"}
		case "transport_v1":
			tc.FakeTCPHandshake = true
		case "transport_v2":
			tc.SendRealClientIP = true
		}
		got, err := DecodeSetupLink(legacySetup(t, map[string]TunnelConfig{key: tc}))
		if err != nil || !reflect.DeepEqual(got, tc) {
			t.Errorf("%s: %v", key, err)
		}
	}
}

func TestCompactSetupWireV1(t *testing.T) {
	// Keep a fixed fixture so a future dictionary change cannot strand v1 links.
	const fixture = "ctunnel://v1_eLtSlDYOguexlNTcfPLylaGlhZ6poZ6hgYGeEVoeM7Q00jPQM4JnEXjewcgyBDOAgaGRsYmpmbmFZWJSckpqGql8JYykjzPVWpiYGCvF1gIGAJciUi8"
	tc, err := DecodeSetupLink(fixture)
	if err != nil || tc.Method != "ws" || tc.Role != "kharej" || tc.Name != "demo" || tc.Token != strings.Repeat("0123456789abcdef", 4) {
		t.Fatalf("v1 fixture: %v", err)
	}
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write(bytes.Repeat([]byte(" "), maxSetupJSON+1))
	w.Close()
	for _, s := range []string{fixture[:len(fixture)-3], fixture + "AAAA", strings.Replace(fixture, "v1_", "v2_", 1), "ctunnel://v1_" + base64.RawURLEncoding.EncodeToString(buf.Bytes())} {
		if _, err := setupLinkJSON(strings.TrimPrefix(s, "ctunnel://")); err == nil && strings.HasPrefix(s, "ctunnel://v1_") {
			t.Fatal("invalid compressed payload accepted")
		}
		if _, err := DecodeSetupLink(s); err == nil {
			t.Fatal("invalid setup link accepted")
		}
	}
}
