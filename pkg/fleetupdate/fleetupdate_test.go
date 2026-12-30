package fleetupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

func makeMinimalELF(arch string, payload []byte) []byte {
	var buf bytes.Buffer
	var ident [16]byte
	ident[0], ident[1], ident[2], ident[3] = 0x7f, 'E', 'L', 'F'
	ident[5] = byte(elf.ELFDATA2LSB)
	ident[6] = byte(elf.EV_CURRENT)
	switch NormalizeArch(arch) {
	case "amd64":
		ident[4] = byte(elf.ELFCLASS64)
		buf.Write(ident[:])
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.ET_EXEC))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.EM_X86_64))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
		buf.Write(make([]byte, 40)) // rest of 64-byte Elf64_Ehdr
	case "arm64":
		ident[4] = byte(elf.ELFCLASS64)
		buf.Write(ident[:])
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.ET_EXEC))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.EM_AARCH64))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
		buf.Write(make([]byte, 40))
	case "armv7":
		ident[4] = byte(elf.ELFCLASS32)
		buf.Write(ident[:])
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.ET_EXEC))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(elf.EM_ARM))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
		buf.Write(make([]byte, 28)) // rest of 52-byte Elf32_Ehdr
	default:
		panic("unsupported test arch: " + arch)
	}
	buf.Write(payload)
	return buf.Bytes()
}

type tarEntry struct {
	name     string
	typeflag byte
	mode     int64
	body     []byte
	linkname string
}

func buildTarGZFile(t *testing.T, dir, filename string, entries []tarEntry) string {
	t.Helper()
	full := filepath.Join(dir, filename)
	f, err := os.Create(full)
	if err != nil {
		t.Fatal(err)
	}
	gzw := gzip.NewWriter(f)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
			if tf == tar.TypeDir {
				mode = 0o755
			}
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if tf != tar.TypeReg && tf != tar.TypeRegA {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if (tf == tar.TypeReg || tf == tar.TypeRegA) && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return full
}

func buildValidBundle(t *testing.T, dir, filename, prefix, ver string, arches []string, priv ed25519.PrivateKey, sigFormat string) (path, sha string, size int64) {
	t.Helper()
	files := map[string][]byte{
		"ctunnel-kernel.sh":       []byte("#!/bin/sh\r\necho kernel " + ver + "\r\n"),
		"ctunnel@.service":        []byte("[Unit]\r\nDescription=ctunnel " + ver + "\r\n"),
		"ctunnel-engine@.service": []byte("[Unit]\r\nDescription=engine " + ver + "\r\n"),
		"ctunnel-panel.service":   []byte("[Unit]\r\nDescription=panel " + ver + "\r\n"),
		"ctunnel-agent.service":   []byte("[Unit]\r\nDescription=agent " + ver + "\r\n"),
		"ctunnel-proxy.service":   []byte("[Unit]\r\nDescription=proxy " + ver + "\r\n"),
		"install.sh":              []byte("#!/bin/sh\nexit 1\n"),
		"OFFLINE.txt":             []byte("offline bundle " + ver + "\n"),
	}
	for _, a := range arches {
		a = NormalizeArch(a)
		// Pad past 32 KiB so streaming always exercises multi-chunk paths.
		pad := bytes.Repeat([]byte(ver+":"+a+"\n"), 2500)
		files["ctunnel-linux-"+a] = makeMinimalELF(a, pad)
		files["ctunnel-engine-linux-"+a] = makeMinimalELF(a, []byte("engine-"+ver+"-"+a))
	}

	var entries []tarEntry
	if prefix != "" {
		entries = append(entries, tarEntry{name: prefix + "/", typeflag: tar.TypeDir, mode: 0o755})
	}
	var sums strings.Builder
	for name, body := range files {
		sum := sha256.Sum256(body)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), name)
		fullName := name
		if prefix != "" {
			fullName = prefix + "/" + name
		}
		entries = append(entries, tarEntry{name: fullName, body: body, mode: 0o644})
	}
	sumsBytes := []byte(sums.String())
	sumsName := "SHA256SUMS"
	if prefix != "" {
		sumsName = prefix + "/SHA256SUMS"
	}
	entries = append(entries, tarEntry{name: sumsName, body: sumsBytes, mode: 0o644})

	if len(priv) == ed25519.PrivateKeySize {
		sig := ed25519.Sign(priv, sumsBytes)
		var encoded []byte
		switch sigFormat {
		case "hex":
			encoded = []byte(hex.EncodeToString(sig) + "\n")
		case "base64":
			encoded = []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
		default:
			encoded = sig
		}
		sigName := "SHA256SUMS.sig"
		if prefix != "" {
			sigName = prefix + "/SHA256SUMS.sig"
		}
		entries = append(entries, tarEntry{name: sigName, body: encoded, mode: 0o644})
	}

	path = buildTarGZFile(t, dir, filename, entries)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return path, hex.EncodeToString(sum[:]), int64(len(raw))
}

func makeTestStore(t *testing.T, tunnels []catalog.TunnelConfig, disabled bool) string {
	t.Helper()
	dir := t.TempDir()
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Tunnels = tunnels
	st.FleetUpdateDisabled = disabled
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func makeMockApplier(t *testing.T, ver string, onEvent func(string)) (*Applier, InstallPaths, *[]string, *[]string) {
	t.Helper()
	root := t.TempDir()
	paths := InstallPaths{
		BinDir:     filepath.Join(root, "bin"),
		LibDir:     filepath.Join(root, "lib"),
		SystemdDir: filepath.Join(root, "systemd"),
	}
	for _, d := range []string{paths.BinDir, paths.LibDir, paths.SystemdDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(paths.BinDir, "ctunnel"), []byte("OLD-BIN"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.BinDir, "ctunnel-engine"), []byte("OLD-ENGINE"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.LibDir, "ctunnel-kernel"), []byte("OLD-KERNEL"), 0o755); err != nil {
		t.Fatal(err)
	}
	var restarted, deferred []string
	var mu sync.Mutex
	app := &Applier{
		Paths: paths,
		Hooks: ApplierHooks{
			VerifyBinary: func(_ context.Context, _ string) (string, error) {
				if onEvent != nil {
					onEvent("verify")
				}
				return ver, nil
			},
			DaemonReload: func(_ context.Context) error { return nil },
			ListActiveUnits: func(_ context.Context) ([]string, error) {
				return []string{"ctunnel-engine@kh1.service", "ctunnel-agent.service"}, nil
			},
			RestartUnit: func(_ context.Context, unit string) error {
				mu.Lock()
				restarted = append(restarted, unit)
				mu.Unlock()
				return nil
			},
			ScheduleSelfRestart: func(unit string) {
				mu.Lock()
				deferred = append(deferred, unit)
				mu.Unlock()
			},
		},
	}
	return app, paths, &restarted, &deferred
}

func startTestAgentServer(t *testing.T, srv *AgentServer) (net.Addr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeListener(ctx, ln)
	}()
	return ln.Addr(), func() {
		cancel()
		<-done
	}
}

func TestProtocolSecurityAndReplayProtection(t *testing.T) {
	token := catalog.GenerateToken()
	wrongToken := catalog.GenerateToken()
	storeDir := makeTestStore(t, []catalog.TunnelConfig{{Name: "kh1", Role: "kharej", Method: "gre", Token: token}}, false)
	nowVal := time.Now()
	srv := NewAgentServer(storeDir)
	srv.StagingRoot = t.TempDir()
	srv.SelfVersion = "2.2.1"
	srv.SelfArch = "amd64"
	srv.Now = func() time.Time { return nowVal }

	addr, stop := startTestAgentServer(t, srv)
	defer stop()

	// 1. Unauthenticated garbage rejected.
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("HELLO_WORLD_NOT_CTFU"))
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var tmp [1]byte
	if _, err := c.Read(tmp[:]); err == nil {
		t.Fatal("expected unauthenticated connection to be closed")
	}
	_ = c.Close()

	// 2. Wrong tunnel secret rejected.
	c, err = net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientHandshake(context.Background(), c, wrongToken, srv.Now); err == nil {
		t.Fatal("expected wrong token handshake to fail")
	}
	_ = c.Close()

	// 3. Expired timestamp (> 60s past and > 60s future) rejected.
	for _, skew := range []time.Duration{-90 * time.Second, 90 * time.Second} {
		c, err = net.Dial("tcp", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		_, err = clientHandshake(context.Background(), c, token, func() time.Time { return nowVal.Add(skew) })
		_ = c.Close()
		if err == nil {
			t.Fatalf("expected handshake with skew %v to fail", skew)
		}
	}

	// 4. Replayed nonce rejected via serverHandshake.
	id, err := DeriveTunnelID(token)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := DeriveMasterKey(token, id)
	if err != nil {
		t.Fatal(err)
	}
	var fixedNonce [nonceLen]byte
	_, _ = rand.Read(fixedNonce[:])
	runRawHandshake := func() error {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		errCh := make(chan error, 1)
		go func() {
			defer serverConn.Close()
			st, _ := catalog.LoadStore(storeDir)
			_, _, herr := srv.serverHandshake(context.Background(), serverConn, st)
			errCh <- herr
		}()
		ts := nowVal.Unix()
		var hello [len(WireMagic) + tunnelIDLen + nonceLen + 8]byte
		off := copy(hello[:], WireMagic)
		off += copy(hello[off:], id[:])
		off += copy(hello[off:], fixedNonce[:])
		binary.BigEndian.PutUint64(hello[off:], uint64(ts))
		if err := writeAll(clientConn, hello[:]); err != nil {
			return <-errCh
		}
		var reply [nonceLen + proofLen]byte
		if _, err := io.ReadFull(clientConn, reply[:]); err != nil {
			return <-errCh
		}
		var sNonce [nonceLen]byte
		copy(sNonce[:], reply[:nonceLen])
		cProof := computeAuthProof(mk, "client-auth", id, fixedNonce, sNonce, ts)
		_ = writeAll(clientConn, cProof[:])
		return <-errCh
	}
	if err := runRawHandshake(); err != nil {
		t.Fatalf("first handshake failed: %v", err)
	}
	if err := runRawHandshake(); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on replayed nonce, got %v", err)
	}

	// 5. Tampered AEAD ciphertext and reordered frame rejected.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	key1 := bytes.Repeat([]byte{0x11}, 32)
	key2 := bytes.Repeat([]byte{0x22}, 32)
	scA, _ := newSecureConn(a, key1, key2)
	scB, _ := newSecureConn(b, key2, key1)
	go func() {
		// Flip one byte in the ciphertext payload of a valid frame.
		rawSend := func(seq uint64, flip bool) {
			plain := []byte{frameJSON, '{', '}'}
			n := seqNonce(seq)
			ct := scA.send.Seal(nil, n[:], plain, n[:])
			if flip {
				ct[0] ^= 0xFF
			}
			var l [4]byte
			binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
			_, _ = a.Write(l[:])
			_, _ = a.Write(ct)
		}
		rawSend(0, true)
	}()
	if _, _, err := scB.readFrame(time.Second); err == nil {
		t.Fatal("expected tampered AEAD frame to fail")
	}

	// Out-of-order frame (seq=1 sent when receiver expects seq=0).
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s1, _ := newSecureConn(c1, key1, key2)
	s2, _ := newSecureConn(c2, key2, key1)
	s1.sendSeq = 1
	go func() { _ = s1.writeFrame(frameJSON, []byte("{}"), time.Second) }()
	if _, _, err := s2.readFrame(time.Second); err == nil {
		t.Fatal("expected reordered frame to fail")
	}
}

func TestRateLimitAndKillSwitch(t *testing.T) {
	token := catalog.GenerateToken()
	storeDir := makeTestStore(t, []catalog.TunnelConfig{{Name: "kh1", Role: "kharej", Method: "gre", Token: token}}, false)
	srv := NewAgentServer(storeDir)
	srv.StagingRoot = t.TempDir()
	addr, stop := startTestAgentServer(t, srv)
	defer stop()

	// Exceed MaxAuthFailsPerMin from loopback.
	for i := 0; i < MaxAuthFailsPerMin; i++ {
		c, err := net.Dial("tcp", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = clientHandshake(context.Background(), c, "bad-token", time.Now)
		_ = c.Close()
	}
	// Next attempt even with VALID token must be rate-limited.
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = clientHandshake(context.Background(), c, token, time.Now)
	_ = c.Close()
	if err == nil {
		t.Fatal("expected valid handshake to be blocked after auth failure burst")
	}

	// Fresh server with FleetUpdateDisabled=true rejects apply & pull_github.
	disabledDir := makeTestStore(t, []catalog.TunnelConfig{{Name: "kh1", Role: "kharej", Method: "gre", Token: token}}, true)
	srv2 := NewAgentServer(disabledDir)
	srv2.StagingRoot = t.TempDir()
	addr2, stop2 := startTestAgentServer(t, srv2)
	defer stop2()

	mgr := NewManager(disabledDir)
	mgr.DialPeer = func(ctx context.Context, _ catalog.TunnelConfig) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr2.String())
	}
	snap, err := mgr.Peers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Peers) != 1 || !snap.Peers[0].Reachable || snap.Peers[0].Allowed {
		t.Fatalf("unexpected preflight under kill-switch: %+v", snap.Peers)
	}
	resp, err := mgr.callPeerPullGitHub(context.Background(), catalog.TunnelConfig{Name: "kh1", Token: token}, "latest")
	if err != nil || resp.OK || resp.Stage != "rejected" {
		t.Fatalf("expected pull_github rejected by kill-switch, got resp=%+v err=%v", resp, err)
	}
	bundlePath, sha, size := buildValidBundle(t, t.TempDir(), "b.tar.gz", "ctunnel-offline", "2.2.3", []string{"amd64"}, nil, "")
	sresp, err := mgr.callPeerApplyStream(context.Background(), catalog.TunnelConfig{Name: "kh1", Token: token}, UploadedBundle{Path: bundlePath, SHA256: sha, Size: size}, nil)
	if err != nil || sresp.OK || sresp.Stage != "rejected" {
		t.Fatalf("expected apply_stream rejected by kill-switch, got resp=%+v err=%v", sresp, err)
	}
}

func TestAntiSSRFAndGitHubFetcher(t *testing.T) {
	badURLs := []string{
		"http://github.com/CIAUB/C-Tunnel/releases/download/v2.2.2/a.tar.gz",
		"https://evil.example.com/CIAUB/C-Tunnel/releases/latest",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1/releases/latest",
		"https://user:pass@api.github.com/repos/CIAUB/C-Tunnel/releases/latest",
		"https://github.com:8443/CIAUB/C-Tunnel/releases/latest",
		"ftp://github.com/CIAUB/C-Tunnel",
	}
	for _, u := range badURLs {
		if err := ValidateGitHubURL(u); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ValidateGitHubURL(%q) = %v, want ErrSSRFBlocked", u, err)
		}
	}
	goodURLs := []string{
		"https://api.github.com/repos/CIAUB/C-Tunnel/releases/latest",
		"https://github.com/CIAUB/C-Tunnel/releases/download/v2.2.2/ctunnel-offline-amd64.tar.gz",
		"https://objects.githubusercontent.com/some-asset",
		"https://release-assets.githubusercontent.com/some-asset",
		"https://codeload.github.com/CIAUB/C-Tunnel/tar.gz/v2.2.2",
	}
	for _, u := range goodURLs {
		if err := ValidateGitHubURL(u); err != nil {
			t.Errorf("ValidateGitHubURL(%q) unexpected error: %v", u, err)
		}
	}

	for _, badTag := range []string{"../main", "v1.2", "v1.2.3-rc1", "http://evil", "main", "1.2.3"} {
		if _, err := ValidateReleaseTag(badTag); err == nil {
			t.Errorf("ValidateReleaseTag(%q) unexpectedly succeeded", badTag)
		}
	}

	f := NewFetcher(t.TempDir())
	f.BaseAPIURL = "https://api.github.com/repos/evil/repo/releases"
	if _, err := f.DownloadRelease(context.Background(), "latest", "amd64", t.TempDir()); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected non-official repo base blocked, got %v", err)
	}

	// Untrusted redirect target must be blocked by CheckGitHubRedirect.
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.example.com/payload.tar.gz", http.StatusFound)
	}))
	defer evilSrv.Close()
	client := &http.Client{CheckRedirect: CheckGitHubRedirect}
	if _, err := client.Get(evilSrv.URL); err == nil || !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected untrusted redirect blocked, got %v", err)
	}

	// Streaming download happy path via mock transport.
	dir := t.TempDir()
	bPath, wantSHA, wantSize := buildValidBundle(t, dir, "rel.tar.gz", "ctunnel-offline", "2.2.3", []string{"amd64"}, nil, "")
	bBytes, err := os.ReadFile(bPath)
	if err != nil {
		t.Fatal(err)
	}
	var mockSrv *httptest.Server
	mockSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.2.3",
				"assets": []map[string]any{
					{"name": "ctunnel-offline-amd64.tar.gz", "browser_download_url": mockSrv.URL + "/asset", "size": len(bBytes)},
				},
			})
		case "/asset":
			_, _ = w.Write(bBytes)
		default:
			w.WriteHeader(404)
		}
	}))
	defer mockSrv.Close()

	f2 := NewFetcher(t.TempDir())
	f2.allowCustomTestURL = true
	f2.BaseAPIURL = mockSrv.URL
	f2.AllowRelay = false
	dl, err := f2.DownloadRelease(context.Background(), "latest", "amd64", t.TempDir())
	if err != nil {
		t.Fatalf("DownloadRelease failed: %v", err)
	}
	defer os.Remove(dl.Path)
	if dl.Version != "2.2.3" || dl.SHA256 != wantSHA || dl.Size != wantSize {
		t.Fatalf("unexpected download metadata: %+v (want sha=%s size=%d)", dl, wantSHA, wantSize)
	}
}

func TestArchiveSanitizerEd25519AndELFArch(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		entries []tarEntry
		wantErr string
	}{
		{"tar_slip", []tarEntry{{name: "../etc/passwd", body: []byte("x")}}, "path traversal"},
		{"nested_tar_slip", []tarEntry{{name: "ctunnel-offline/../../etc/passwd", body: []byte("x")}}, "path traversal"},
		{"abs_path", []tarEntry{{name: "/etc/passwd", body: []byte("x")}}, "absolute path"},
		{"backslash", []tarEntry{{name: `ctunnel-offline\ctunnel-linux-amd64`, body: []byte("x")}}, "invalid entry path"},
		{"symlink", []tarEntry{{name: "ctunnel-linux-amd64", typeflag: tar.TypeSymlink, linkname: "/bin/sh"}}, "disallowed entry type"},
		{"hardlink", []tarEntry{{name: "ctunnel-linux-amd64", typeflag: tar.TypeLink, linkname: "other"}}, "disallowed entry type"},
		{"fifo", []tarEntry{{name: "ctunnel-linux-amd64", typeflag: tar.TypeFifo}}, "disallowed entry type"},
		{"setuid", []tarEntry{{name: "ctunnel-linux-amd64", mode: 0o4755, body: []byte("x")}}, "special mode bits"},
		{"setgid", []tarEntry{{name: "ctunnel-linux-amd64", mode: 0o2755, body: []byte("x")}}, "special mode bits"},
		{"sticky", []tarEntry{{name: "ctunnel-linux-amd64", mode: 0o1755, body: []byte("x")}}, "special mode bits"},
		{"disallowed_file", []tarEntry{{name: "evil.sh", body: []byte("rm -rf /")}}, "disallowed filename"},
		{"duplicate_file", []tarEntry{{name: "LICENSE", body: []byte("a")}, {name: "ctunnel-offline/LICENSE", body: []byte("b")}}, "duplicate entry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := buildTarGZFile(t, dir, tc.name+".tar.gz", tc.entries)
			_, err := ExtractAndVerifyBundle(p, filepath.Join(dir, "out-"+tc.name), "amd64")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	// Zip-bomb exceeding MaxDecompressedSize (200 MiB of zeros compresses to ~200 KiB).
	bombPath := filepath.Join(dir, "bomb.tar.gz")
	bf, err := os.Create(bombPath)
	if err != nil {
		t.Fatal(err)
	}
	gzw := gzip.NewWriter(bf)
	tw := tar.NewWriter(gzw)
	bombSize := MaxDecompressedSize + (2 << 20)
	if err := tw.WriteHeader(&tar.Header{Name: "ctunnel-linux-amd64", Typeflag: tar.TypeReg, Mode: 0o644, Size: bombSize}); err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 1<<20)
	for written := int64(0); written < bombSize; written += int64(len(zeros)) {
		if _, err := tw.Write(zeros); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	_ = bf.Close()
	if _, err := ExtractAndVerifyBundle(bombPath, filepath.Join(dir, "bomb-out"), "amd64"); !errors.Is(err, ErrArchiveTooLarge) {
		t.Fatalf("expected ErrArchiveTooLarge for zip bomb, got %v", err)
	}

	// Corrupt SHA-256 checksum rejected.
	badSums := buildTarGZFile(t, dir, "badsha.tar.gz", []tarEntry{
		{name: "ctunnel-linux-amd64", body: makeMinimalELF("amd64", nil)},
		{name: "SHA256SUMS", body: []byte(strings.Repeat("0", 64) + "  ctunnel-linux-amd64\n")},
	})
	if _, err := ExtractAndVerifyBundle(badSums, filepath.Join(dir, "badsha-out"), "amd64"); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch, got %v", err)
	}

	// Wrong ELF arch (amd64 bundle sent to arm64 peer).
	amdPath, _, _ := buildValidBundle(t, dir, "amd64.tar.gz", "ctunnel-offline", "2.2.3", []string{"amd64"}, nil, "")
	if _, err := ExtractAndVerifyBundle(amdPath, filepath.Join(dir, "wrong-arch-out"), "arm64"); err == nil || err.Error() != "arch mismatch (peer=arm64, bundle=amd64)" {
		t.Fatalf("expected exact arch mismatch error, got %v", err)
	}

	// Spoofed filename (arm64 name containing amd64 ELF).
	spoofBin := makeMinimalELF("amd64", []byte("spoof"))
	spoofSum := sha256.Sum256(spoofBin)
	engBin := makeMinimalELF("arm64", []byte("eng"))
	engSum := sha256.Sum256(engBin)
	spoofPath := buildTarGZFile(t, dir, "spoof.tar.gz", []tarEntry{
		{name: "ctunnel-linux-arm64", body: spoofBin},
		{name: "ctunnel-engine-linux-arm64", body: engBin},
		{name: "SHA256SUMS", body: []byte(fmt.Sprintf("%x  ctunnel-linux-arm64\n%x  ctunnel-engine-linux-arm64\n", spoofSum, engSum))},
	})
	if _, err := ExtractAndVerifyBundle(spoofPath, filepath.Join(dir, "spoof-out"), "arm64"); err == nil || !strings.HasPrefix(err.Error(), "arch mismatch (peer=arm64,") {
		t.Fatalf("expected spoofed ELF arch mismatch, got %v", err)
	}
	if arches, err := InspectBundleArches(spoofPath); err != nil || len(arches) != 0 {
		t.Fatalf("expected InspectBundleArches to reject spoofed pair, got arches=%v err=%v", arches, err)
	}

	// InspectBundleArches detects multi-arch bundle cleanly.
	multiPath, _, _ := buildValidBundle(t, dir, "universal.tar.gz", "ctunnel-offline", "2.2.3", []string{"amd64", "arm64"}, nil, "")
	arches, err := InspectBundleArches(multiPath)
	if err != nil || strings.Join(arches, ",") != "amd64,arm64" {
		t.Fatalf("unexpected InspectBundleArches: arches=%v err=%v", arches, err)
	}

	// Forward-compatible Ed25519 verification (missing, invalid, raw, hex, base64).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := ReleasePublicKey
	ReleasePublicKey = pub
	t.Cleanup(func() { ReleasePublicKey = oldKey })

	if _, err := ExtractAndVerifyBundle(amdPath, filepath.Join(dir, "nosig"), "amd64"); err == nil || !strings.Contains(err.Error(), "missing SHA256SUMS.sig") {
		t.Fatalf("expected missing sig rejected, got %v", err)
	}
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	badSigPath, _, _ := buildValidBundle(t, dir, "badsig.tar.gz", "ctunnel-offline", "2.2.3", []string{"amd64"}, wrongPriv, "hex")
	if _, err := ExtractAndVerifyBundle(badSigPath, filepath.Join(dir, "badsig"), "amd64"); err == nil || !strings.Contains(err.Error(), "invalid Ed25519 signature") {
		t.Fatalf("expected invalid sig rejected, got %v", err)
	}
	for _, fmtName := range []string{"raw", "hex", "base64"} {
		signedPath, _, _ := buildValidBundle(t, dir, "signed-"+fmtName+".tar.gz", "ctunnel-offline", "2.2.3", []string{"amd64"}, priv, fmtName)
		if _, err := ExtractAndVerifyBundle(signedPath, filepath.Join(dir, "signed-"+fmtName), "amd64"); err != nil {
			t.Fatalf("valid %s-signed bundle failed: %v", fmtName, err)
		}
	}
}

func TestAtomicApplyAndAutomaticRollback(t *testing.T) {
	dir := t.TempDir()
	bPath, _, _ := buildValidBundle(t, dir, "apply.tar.gz", "ctunnel-offline", "2.3.0", []string{"amd64"}, nil, "")
	bundle, err := ExtractAndVerifyBundle(bPath, filepath.Join(dir, "extract"), "amd64")
	if err != nil {
		t.Fatal(err)
	}

	// Happy path: CRLF normalized, only active services restarted, selfUnit deferred.
	app, paths, restarted, deferred := makeMockApplier(t, "2.3.0", nil)
	res, err := app.Apply(context.Background(), "job1", bundle, "ctunnel-agent.service")
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if res.Version != "2.3.0" || len(*restarted) != 1 || (*restarted)[0] != "ctunnel-engine@kh1.service" {
		t.Fatalf("unexpected apply result: res=%+v restarted=%v", res, *restarted)
	}
	if len(*deferred) != 1 || (*deferred)[0] != "ctunnel-agent.service" {
		t.Fatalf("expected selfUnit deferred, got %v", *deferred)
	}
	kernelBytes, _ := os.ReadFile(filepath.Join(paths.LibDir, "ctunnel-kernel"))
	if bytes.Contains(kernelBytes, []byte("\r\n")) {
		t.Fatal("expected CRLF normalized in ctunnel-kernel")
	}

	// Rollback on pre-apply VerifyBinary failure leaves original binary untouched.
	app2, paths2, _, _ := makeMockApplier(t, "2.3.0", nil)
	app2.Hooks.VerifyBinary = func(context.Context, string) (string, error) { return "", errors.New("broken binary") }
	if _, err := app2.Apply(context.Background(), "job2", bundle, "ctunnel-agent.service"); err == nil {
		t.Fatal("expected Apply to fail on VerifyBinary error")
	}
	if got, _ := os.ReadFile(filepath.Join(paths2.BinDir, "ctunnel")); string(got) != "OLD-BIN" {
		t.Fatalf("binary modified despite VerifyBinary failure: %q", string(got))
	}

	// Rollback on post-apply RestartUnit failure restores every original file intact.
	app3, paths3, _, _ := makeMockApplier(t, "2.3.0", nil)
	var restartCalls int
	app3.Hooks.RestartUnit = func(_ context.Context, unit string) error {
		restartCalls++
		if restartCalls == 1 {
			return errors.New("service failed to start")
		}
		return nil
	}
	err = func() error {
		_, e := app3.Apply(context.Background(), "job3", bundle, "ctunnel-agent.service")
		return e
	}()
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rolled back error, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(paths3.BinDir, "ctunnel")); string(got) != "OLD-BIN" {
		t.Fatalf("ctunnel not rolled back: %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(paths3.BinDir, "ctunnel-engine")); string(got) != "OLD-ENGINE" {
		t.Fatalf("ctunnel-engine not rolled back: %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(paths3.LibDir, "ctunnel-kernel")); string(got) != "OLD-KERNEL" {
		t.Fatalf("ctunnel-kernel not rolled back: %q", string(got))
	}
}

func TestHubLastOrderingSingleFlightAndL4Socket(t *testing.T) {
	tok1 := catalog.GenerateToken()
	tok2 := catalog.GenerateToken()
	hubDir := makeTestStore(t, []catalog.TunnelConfig{
		{Name: "p1", Role: "iran", Method: "gre", TunRemote4: "10.77.1.2", Token: tok1},
		{Name: "p2", Role: "iran", Method: "tcp", Token: tok2}, // InterfaceLess L4!
	}, false)

	peer1Dir := makeTestStore(t, []catalog.TunnelConfig{{Name: "p1", Role: "kharej", Method: "gre", Token: tok1}}, false)
	peer2Dir := makeTestStore(t, []catalog.TunnelConfig{{Name: "p2", Role: "kharej", Method: "tcp", Token: tok2}}, false)

	var eventMu sync.Mutex
	var events []string
	record := func(e string) {
		eventMu.Lock()
		events = append(events, e)
		eventMu.Unlock()
	}

	p1Srv := NewAgentServer(peer1Dir)
	p1Srv.StagingRoot = t.TempDir()
	p1Srv.SelfArch = "amd64"
	p1Srv.SelfVersion = "2.2.1"
	p1Srv.Applier, _, _, _ = makeMockApplier(t, "2.3.0", func(string) {
		time.Sleep(40 * time.Millisecond)
		record("peer1-applied")
	})
	p1Addr, stop1 := startTestAgentServer(t, p1Srv)
	defer stop1()

	p2Srv := NewAgentServer(peer2Dir)
	p2Srv.StagingRoot = t.TempDir()
	p2Srv.SelfArch = "arm64"
	p2Srv.SelfVersion = "2.2.1"
	p2Srv.Applier, _, _, _ = makeMockApplier(t, "2.3.0", func(string) {
		time.Sleep(60 * time.Millisecond)
		record("peer2-applied")
	})
	p2Addr, stop2 := startTestAgentServer(t, p2Srv)
	defer stop2()

	// Create a fake L4 tg.sock for p2 verifying the 2-byte big-endian FleetPort header!
	l4Root := t.TempDir()
	sockDir := filepath.Join(l4Root, "ct-p2")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockLn, err := net.Listen("unix", filepath.Join(sockDir, "tg.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var gotPort atomic.Int32
	sockCtx, sockCancel := context.WithCancel(context.Background())
	var sockWG sync.WaitGroup
	sockWG.Go(func() {
		stopClose := context.AfterFunc(sockCtx, func() { _ = sockLn.Close() })
		defer stopClose()
		for {
			uc, uerr := sockLn.Accept()
			if uerr != nil {
				return
			}
			sockWG.Go(func() {
				defer uc.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(uc, hdr[:]); err != nil {
					return
				}
				gotPort.Store(int32(binary.BigEndian.Uint16(hdr[:])))
				tc, derr := net.Dial("tcp", p2Addr.String())
				if derr != nil {
					return
				}
				defer tc.Close()
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(tc, uc)
					_ = tc.Close()
				}()
				_, _ = io.Copy(uc, tc)
				_ = uc.Close()
				<-done
			})
		}
	})
	defer func() {
		sockCancel()
		sockWG.Wait()
	}()

	dir := t.TempDir()
	bPath, bSHA, bSize := buildValidBundle(t, dir, "universal.tar.gz", "ctunnel-offline", "2.3.0", []string{"amd64", "arm64"}, nil, "")
	mgr := NewManager(hubDir)
	mgr.StagingRoot = t.TempDir()
	mgr.SelfArch = "amd64"
	mgr.SelfVersion = "2.2.1"
	mgr.L4Dir = l4Root
	mgr.Applier, _, _, _ = makeMockApplier(t, "2.3.0", func(string) { record("hub-applied") })
	mgr.DialPeer = func(ctx context.Context, tc catalog.TunnelConfig) (net.Conn, error) {
		if tc.Name == "p1" {
			return (&net.Dialer{}).DialContext(ctx, "tcp", p1Addr.String())
		}
		// Use real L4 socket dial path for p2!
		return mgr.dialPeerDefault(ctx, tc)
	}

	_, err = mgr.Start(context.Background(), StartRequest{
		Mode:        "upload",
		IncludeSelf: true,
		Uploads:     []UploadedBundle{{Path: bPath, SHA256: bSHA, Size: bSize}},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	// Single-flight rejection while running.
	if _, err := mgr.Start(context.Background(), StartRequest{
		Mode:        "upload",
		IncludeSelf: true,
		Uploads:     []UploadedBundle{{Path: bPath, SHA256: bSHA, Size: bSize}},
	}); !errors.Is(err, ErrJobRunning) {
		t.Fatalf("expected ErrJobRunning, got %v", err)
	}

	mgr.Wait()
	st := mgr.Status()
	if st.State != "completed" || st.Running {
		t.Fatalf("expected completed job, got %+v", st)
	}
	if gotPort.Load() != FleetPort {
		t.Fatalf("expected L4 tg.sock header port %d, got %d", FleetPort, gotPort.Load())
	}
	if len(events) != 3 || events[2] != "hub-applied" {
		t.Fatalf("hub was not applied last! events=%v", events)
	}
}

func TestFleetUpdateLeakSoak(t *testing.T) {
	token := catalog.GenerateToken()
	hubDir := makeTestStore(t, []catalog.TunnelConfig{{Name: "p1", Role: "iran", Method: "gre", TunRemote4: "10.77.1.2", Token: token}}, false)
	peerDir := makeTestStore(t, []catalog.TunnelConfig{{Name: "p1", Role: "kharej", Method: "gre", Token: token}}, false)

	peerStage := t.TempDir()
	hubStage := t.TempDir()
	srv := NewAgentServer(peerDir)
	srv.StagingRoot = peerStage
	srv.SelfArch = "amd64"
	srv.SelfVersion = "2.2.1"
	srv.Applier, _, _, _ = makeMockApplier(t, "2.3.0", nil)
	addr, stop := startTestAgentServer(t, srv)
	defer stop()

	dir := t.TempDir()
	goodPath, goodSHA, goodSize := buildValidBundle(t, dir, "good.tar.gz", "ctunnel-offline", "2.3.0", []string{"amd64"}, nil, "")
	wrongArchPath, wrongSHA, wrongSize := buildValidBundle(t, dir, "arm64.tar.gz", "ctunnel-offline", "2.3.0", []string{"arm64"}, nil, "")
	corruptPath := buildTarGZFile(t, dir, "corrupt.tar.gz", []tarEntry{{name: "../evil", body: []byte("bad")}})
	corruptRaw, _ := os.ReadFile(corruptPath)
	corruptSum := sha256.Sum256(corruptRaw)
	corruptSHA := hex.EncodeToString(corruptSum[:])
	corruptSize := int64(len(corruptRaw))

	mgr := NewManager(hubDir)
	mgr.StagingRoot = hubStage
	mgr.SelfArch = "amd64"
	mgr.DialPeer = func(ctx context.Context, _ catalog.TunnelConfig) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	}

	sample := func() (int, uint64) {
		for range 3 {
			runtime.GC()
			time.Sleep(10 * time.Millisecond)
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return runtime.NumGoroutine(), ms.HeapAlloc
	}

	// Warm up once before measuring baseline.
	_, _ = mgr.Start(context.Background(), StartRequest{
		Mode:    "upload",
		Uploads: []UploadedBundle{{Path: goodPath, SHA256: goodSHA, Size: goodSize}},
	})
	mgr.Wait()
	baseG, baseHeap := sample()

	const cycles = 12
	for i := 0; i < cycles; i++ {
		// 1. Success cycle.
		if _, err := mgr.Start(context.Background(), StartRequest{
			Mode:    "upload",
			Uploads: []UploadedBundle{{Path: goodPath, SHA256: goodSHA, Size: goodSize}},
		}); err != nil {
			t.Fatalf("cycle %d success start: %v", i, err)
		}
		mgr.Wait()

		// 2. Arch mismatch cycle.
		if _, err := mgr.Start(context.Background(), StartRequest{
			Mode:    "upload",
			Uploads: []UploadedBundle{{Path: wrongArchPath, SHA256: wrongSHA, Size: wrongSize}},
		}); err != nil {
			t.Fatalf("cycle %d arch mismatch start: %v", i, err)
		}
		mgr.Wait()

		// 3. Corrupt archive cycle.
		if _, err := mgr.Start(context.Background(), StartRequest{
			Mode:    "upload",
			Uploads: []UploadedBundle{{Path: corruptPath, SHA256: corruptSHA, Size: corruptSize}},
		}); err != nil {
			t.Fatalf("cycle %d corrupt start: %v", i, err)
		}
		mgr.Wait()

		// 4. Mid-stream disconnect directly to AgentServer.
		if conn, derr := net.Dial("tcp", addr.String()); derr == nil {
			if sc, herr := clientHandshake(context.Background(), conn, token, time.Now); herr == nil {
				_ = sc.writeJSON(Request{Op: OpApplyStream, ExpectedSHA256: goodSHA, TotalSize: goodSize}, time.Second)
				var ready ApplyResponse
				_ = sc.readJSON(&ready, time.Second)
				_ = sc.writeFrame(frameChunk, bytes.Repeat([]byte{0x42}, 1024), time.Second)
			}
			_ = conn.Close()
		}

		// 5. Context cancel mid-job.
		if _, err := mgr.Start(context.Background(), StartRequest{
			Mode:    "upload",
			Uploads: []UploadedBundle{{Path: goodPath, SHA256: goodSHA, Size: goodSize}},
		}); err == nil {
			mgr.Cancel()
			mgr.Wait()
		}
	}

	// Wait briefly for detached mid-stream server goroutine to finish cleanup.
	time.Sleep(50 * time.Millisecond)
	afterG, afterHeap := sample()
	deltaG := afterG - baseG
	var heapGrowth int64 = int64(afterHeap) - int64(baseHeap)
	t.Logf("LEAK SOAK (%d cycles): goroutines base=%d after=%d delta=%d; heapAlloc base=%d after=%d delta=%d",
		cycles, baseG, afterG, deltaG, baseHeap, afterHeap, heapGrowth)

	if deltaG > 0 {
		t.Fatalf("goroutine leak detected: base=%d after=%d delta=%d", baseG, afterG, deltaG)
	}
	if heapGrowth > 4<<20 {
		t.Fatalf("excessive heap growth: %d bytes (base=%d after=%d)", heapGrowth, baseHeap, afterHeap)
	}
	for label, root := range map[string]string{"peer": peerStage, "hub": hubStage} {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatalf("read %s staging dir: %v", label, err)
		}
		if len(entries) != 0 {
			t.Fatalf("leftover %s staging entries: %v", label, entries)
		}
	}
}
