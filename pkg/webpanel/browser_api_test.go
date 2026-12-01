//go:build browser

package webpanel

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"ctunnel/pkg/version"
)

// Run with Playwright and Chromium installed:
// go test -tags browser -run '^TestBrowserPanelAPI$' ./pkg/webpanel
func TestBrowserPanelAPI(t *testing.T) {
	panel, store, _ := setup(t)
	input, err := json.Marshal(map[string]string{"base": panel.base, "code": store.PanelCode, "version": version.Version})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "tests", "panel-browser-api.mjs"))
	cmd.Stdin = bytes.NewReader(input)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Chromium panel API check: %v\n%s", err, out)
	}
}
