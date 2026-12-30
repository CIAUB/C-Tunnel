package webpanel

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/fleetupdate"
)

func wpMinimalELF(arch string) []byte {
	var buf bytes.Buffer
	var ident [16]byte
	ident[0], ident[1], ident[2], ident[3] = 0x7f, 'E', 'L', 'F'
	ident[5] = byte(elf.ELFDATA2LSB)
	ident[6] = byte(elf.EV_CURRENT)
	if arch == "arm64" {
		ident[4] = byte(elf.ELFCLASS64)
		buf.Write(ident[:])
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.ET_EXEC))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.EM_AARCH64))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
		buf.Write(make([]byte, 40))
	} else {
		ident[4] = byte(elf.ELFCLASS64)
		buf.Write(ident[:])
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.ET_EXEC))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.EM_X86_64))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
		buf.Write(make([]byte, 40))
	}
	buf.Write(bytes.Repeat([]byte("CT"), 256))
	return buf.Bytes()
}

func wpMakeBundleBytes(t *testing.T, arches ...string) []byte {
	t.Helper()
	files := map[string][]byte{
		"ctunnel-kernel.sh":       []byte("#!/bin/sh\necho ok\n"),
		"ctunnel@.service":        []byte("[Unit]\n"),
		"ctunnel-engine@.service": []byte("[Unit]\n"),
		"ctunnel-panel.service":   []byte("[Unit]\n"),
		"ctunnel-agent.service":   []byte("[Unit]\n"),
	}
	for _, a := range arches {
		files["ctunnel-linux-"+a] = wpMinimalELF(a)
		files["ctunnel-engine-linux-"+a] = wpMinimalELF(a)
	}
	var raw bytes.Buffer
	gzw := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gzw)
	var sums strings.Builder
	for name, body := range files {
		sum := sha256.Sum256(body)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), name)
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	sb := []byte(sums.String())
	if err := tw.WriteHeader(&tar.Header{Name: "SHA256SUMS", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(sb))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(sb); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gzw.Close()
	return raw.Bytes()
}

func TestFleetUpdateEndpointsSecurityAndStreamingUpload(t *testing.T) {
	c, st, _ := setup(t)
	token := catalog.GenerateToken()
	st.Tunnels = []catalog.TunnelConfig{
		{Name: "peer1", Role: "iran", Method: "gre", TunRemote4: "10.77.1.2", Token: token},
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}

	// Start a mock peer AgentServer.
	peerDir := t.TempDir()
	pst, err := catalog.LoadStore(peerDir)
	if err != nil {
		t.Fatal(err)
	}
	pst.Tunnels = []catalog.TunnelConfig{{Name: "peer1", Role: "kharej", Method: "gre", Token: token}}
	if err := pst.Save(); err != nil {
		t.Fatal(err)
	}
	peerRoot := t.TempDir()
	peerSrv := fleetupdate.NewAgentServer(peerDir)
	peerSrv.StagingRoot = t.TempDir()
	peerSrv.SelfArch = "amd64"
	peerSrv.SelfVersion = "2.2.1"
	gate := make(chan struct{})
	peerSrv.Applier = &fleetupdate.Applier{
		Paths: fleetupdate.InstallPaths{
			BinDir:     filepath.Join(peerRoot, "bin"),
			LibDir:     filepath.Join(peerRoot, "lib"),
			SystemdDir: filepath.Join(peerRoot, "systemd"),
		},
		Hooks: fleetupdate.ApplierHooks{
			VerifyBinary: func(context.Context, string) (string, error) {
				<-gate
				return "2.3.0", nil
			},
			DaemonReload:        func(context.Context) error { return nil },
			ListActiveUnits:     func(context.Context) ([]string, error) { return nil, nil },
			RestartUnit:         func(context.Context, string) error { return nil },
			ScheduleSelfRestart: func(string) {},
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peerCtx, peerCancel := context.WithCancel(context.Background())
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		peerSrv.ServeListener(peerCtx, ln)
	}()
	defer func() {
		peerCancel()
		<-peerDone
	}()

	uploadStage := t.TempDir()
	c.server.fleet = fleetupdate.NewManager(st.Dir)
	c.server.fleet.StagingRoot = uploadStage
	c.server.fleet.SelfArch = "amd64"
	c.server.fleet.DialPeer = func(ctx context.Context, _ catalog.TunnelConfig) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}

	// 1. Unauthenticated requests rejected (401).
	res, _ := c.do(http.MethodGet, "/api/fleet-update/peers", nil)
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", res.StatusCode)
	}

	c.login(st.PanelCode)

	// 2. CSRF protection enforced on POST endpoints.
	origCSRF := c.csrf
	c.csrf = ""
	res, _ = c.do(http.MethodPost, "/api/fleet-update/policy", map[string]any{"disabled": true})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", res.StatusCode)
	}
	c.csrf = origCSRF

	// 2b. Cross-origin request rejected (403).
	badOriginReq, _ := http.NewRequest(http.MethodPost, c.base+"/api/fleet-update/policy", bytes.NewReader([]byte(`{"disabled":true}`)))
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("Origin", "https://evil.example")
	badOriginReq.Header.Set("X-CSRF-Token", c.csrf)
	if c.cookie != nil {
		badOriginReq.AddCookie(c.cookie)
	}
	badOriginRes, err := http.DefaultClient.Do(badOriginReq)
	if err != nil {
		t.Fatal(err)
	}
	badOriginRes.Body.Close()
	if badOriginRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", badOriginRes.StatusCode)
	}

	// 2c. Unsupported Content-Type rejected (415).
	badCTReq, _ := http.NewRequest(http.MethodPost, c.base+"/api/fleet-update/start", bytes.NewReader([]byte("x=1")))
	badCTReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCTReq.Header.Set("X-CSRF-Token", c.csrf)
	if c.cookie != nil {
		badCTReq.AddCookie(c.cookie)
	}
	badCTRes, err := http.DefaultClient.Do(badCTReq)
	if err != nil {
		t.Fatal(err)
	}
	badCTRes.Body.Close()
	if badCTRes.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on unsupported content-type, got %d", badCTRes.StatusCode)
	}

	// 3. Policy endpoint updates state.json.
	res, _ = c.do(http.MethodPost, "/api/fleet-update/policy", map[string]any{"disabled": true})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on policy toggle, got %d", res.StatusCode)
	}
	reloaded, err := catalog.LoadStore(st.Dir)
	if err != nil || !reloaded.FleetUpdateDisabled {
		t.Fatalf("expected fleet_update_disabled=true saved, got %v err=%v", reloaded.FleetUpdateDisabled, err)
	}

	// 4. GET /api/fleet-update/peers returns self + live peer info.
	peersReq, _ := http.NewRequest(http.MethodGet, c.base+"/api/fleet-update/peers", nil)
	if c.cookie != nil {
		peersReq.AddCookie(c.cookie)
	}
	res, err = http.DefaultClient.Do(peersReq)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		t.Fatalf("expected 200 on peers, got %d", res.StatusCode)
	}
	var snap fleetupdate.PeersSnapshot
	if err := json.NewDecoder(res.Body).Decode(&snap); err != nil {
		res.Body.Close()
		t.Fatal(err)
	}
	res.Body.Close()
	if !snap.Self.FleetUpdateDisabled || len(snap.Peers) != 1 || !snap.Peers[0].Reachable || snap.Peers[0].Arch != "amd64" {
		t.Fatalf("unexpected peers snapshot: %+v", snap)
	}

	// 5. Missing confirm=true returns 400.
	res, _ = c.do(http.MethodPost, "/api/fleet-update/start", map[string]any{
		"mode":    "github",
		"version": "latest",
		"peers":   []string{"peer1"},
		"confirm": false,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without confirm=true, got %d", res.StatusCode)
	}

	// 6. Multipart streaming upload helper.
	bundleBytes := wpMakeBundleBytes(t, "amd64")
	postMultipart := func(confirm, peersField, includeSelf string, withCSRF bool) (*http.Response, string) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, err := mw.CreateFormFile("bundle", "ctunnel-offline-amd64.tar.gz")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(bundleBytes)
		if peersField != "" {
			_ = mw.WriteField("peers", peersField)
		}
		if includeSelf != "" {
			_ = mw.WriteField("include_self", includeSelf)
		}
		if confirm != "" {
			_ = mw.WriteField("confirm", confirm)
		}
		_ = mw.Close()

		req, err := http.NewRequest(http.MethodPost, c.base+"/api/fleet-update/start", &body)
		if err != nil {
			t.Fatal(err)
		}
		parsedBase, _ := url.Parse(c.base)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", parsedBase.Scheme+"://"+parsedBase.Host)
		if c.cookie != nil {
			req.AddCookie(c.cookie)
		}
		if withCSRF {
			req.Header.Set("X-CSRF-Token", c.csrf)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(raw)
	}

	// CSRF enforced on multipart upload too.
	res, _ = postMultipart("true", `["peer1"]`, "false", false)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on multipart without CSRF, got %d", res.StatusCode)
	}

	// confirm=false rejected and temp dir cleaned up.
	res, _ = postMultipart("false", "peer1", "false", true)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on multipart confirm=false, got %d", res.StatusCode)
	}
	if ents, _ := os.ReadDir(uploadStage); len(ents) != 0 {
		t.Fatalf("expected uploadStage clean after 400, got %v", ents)
	}

	// 7. Valid multipart upload starts job (202 Accepted) and concurrent start returns 409 Conflict!
	res, raw := postMultipart("true", `["peer1"]`, "false", true)
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 on valid multipart start, got %d body=%s", res.StatusCode, raw)
	}

	// Second concurrent start must return 409 Conflict.
	res, _ = postMultipart("true", `["peer1"]`, "false", true)
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict while job active, got %d", res.StatusCode)
	}

	// Check live status endpoint reports running=true.
	getStatus := func() fleetupdate.JobStatus {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, c.base+"/api/fleet-update/status", nil)
		if c.cookie != nil {
			req.AddCookie(c.cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var stOut fleetupdate.JobStatus
		if err := json.NewDecoder(resp.Body).Decode(&stOut); err != nil {
			t.Fatal(err)
		}
		return stOut
	}
	if live := getStatus(); !live.Running {
		t.Fatalf("expected job running=true, got %+v", live)
	}

	// Release gate so job completes cleanly.
	close(gate)
	c.server.fleet.Wait()

	final := getStatus()
	if final.Running || final.State != "completed" || len(final.Peers) != 1 || final.Peers[0].Stage != "updated" {
		t.Fatalf("unexpected final status: %+v", final)
	}
	if ents, _ := os.ReadDir(uploadStage); len(ents) != 0 {
		t.Fatalf("expected uploadStage clean after completion, got %v", ents)
	}

	// Cancel when idle returns 200 cancelled=false.
	res, cancelResp := c.do(http.MethodPost, "/api/fleet-update/cancel", map[string]any{})
	if res.StatusCode != http.StatusOK || cancelResp["cancelled"] != false {
		t.Fatalf("unexpected idle cancel response: %d %+v", res.StatusCode, cancelResp)
	}

	// Small wait ensures test server background cleanup doesn't race.
	time.Sleep(10 * time.Millisecond)
}
