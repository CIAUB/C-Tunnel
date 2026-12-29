package webpanel

import (
	"compress/gzip"
	"html"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctunnel/pkg/version"
)

func TestServedPanelMinifiesAndMatchesCSPHashes(t *testing.T) {
	p := servedPanel()
	wantVersion := ">v" + html.EscapeString(strings.TrimPrefix(version.Version, "v")) + "</span>"
	if !strings.Contains(string(p.raw), wantVersion) || strings.Contains(string(p.raw), "{{PANEL_VERSION}}") {
		t.Fatal("login page does not contain the build version")
	}
	if len(p.raw) == 0 || len(p.raw) >= len(indexHTML)+len(i18nJS) {
		t.Fatalf("expected minified index smaller than raw+i18n: raw=%d orig=%d", len(p.raw), len(indexHTML)+len(i18nJS))
	}
	if strings.Contains(string(p.raw), "/*{{PANEL_I18N}}*/") || !strings.Contains(string(p.raw), "CT_I18N") {
		t.Fatal("served panel did not inject i18n dictionary")
	}
	if len(p.gz) == 0 || len(p.gz) >= len(p.raw) {
		t.Fatalf("expected gzip smaller than minified raw: gz=%d raw=%d", len(p.gz), len(p.raw))
	}
	if p.styleHash == "" || p.scriptHash == "" {
		t.Fatalf("missing CSP hashes: style=%q script=%q", p.styleHash, p.scriptHash)
	}
	if p.styleHash != hashInlineTag(p.raw, "style") || p.scriptHash != hashInlineTag(p.raw, "script") {
		t.Fatal("CSP hashes do not match served inline blocks")
	}
	if nodePath, err := exec.LookPath("node"); err == nil {
		doc := string(p.raw)
		start := strings.Index(doc, "<script>")
		end := strings.Index(doc, "</script>")
		if start < 0 || end <= start {
			t.Fatal("missing <script> block in minified HTML")
		}
		tmp := filepath.Join(t.TempDir(), "panel.js")
		if err := os.WriteFile(tmp, []byte(doc[start+len("<script>"):end]), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(nodePath, "--check", tmp).CombinedOutput(); err != nil {
			t.Fatalf("minified JS syntax error: %v\n%s", err, string(out))
		}
	}
}

func TestIndexSupportsGzipAndETagRevalidation(t *testing.T) {
	c, _, _ := setup(t)
	req, _ := http.NewRequest(http.MethodGet, c.base+"/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	hc := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /: %d", res.StatusCode)
	}
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", res.Header.Get("Content-Encoding"))
	}
	etag := res.Header.Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag on index")
	}
	gr, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	body, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || !strings.Contains(string(body), "C-Tunnel") {
		t.Fatalf("unexpected decoded index body: err=%v len=%d", err, len(body))
	}

	req2, _ := http.NewRequest(http.MethodGet, c.base+"/", nil)
	req2.Header.Set("If-None-Match", etag)
	res2, err := hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match status = %d, want 304", res2.StatusCode)
	}
	req3, _ := http.NewRequest(http.MethodGet, c.base+"/", nil)
	req3.Header.Set("Accept-Encoding", "gzip;q=0, identity")
	res3, err := hc.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	res3.Body.Close()
	if res3.Header.Get("Content-Encoding") == "gzip" {
		t.Fatal("gzip;q=0 must not return gzip Content-Encoding")
	}
	req4, _ := http.NewRequest(http.MethodGet, c.base+"/", nil)
	req4.Header.Set("If-None-Match", `"other", W/`+etag)
	res4, err := hc.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	res4.Body.Close()
	if res4.StatusCode != http.StatusNotModified {
		t.Fatalf("multi/weak If-None-Match status = %d, want 304", res4.StatusCode)
	}
}

func BenchmarkCachedPanel(b *testing.B) {
	_ = servedPanel()
	b.ReportAllocs()
	for b.Loop() {
		if servedPanel().etag == "" {
			b.Fatal("missing panel ETag")
		}
	}
}
