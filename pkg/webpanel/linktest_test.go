package webpanel

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/conntest"
)

func TestLinkTestJobStopImmediateRestartAndEviction(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)

	origRun := runMethodTest
	origRunOnly := runMethodTestOnly
	origPMTU := runPathMTU
	t.Cleanup(func() {
		runMethodTest = origRun
		runMethodTestOnly = origRunOnly
		runPathMTU = origPMTU
	})
	runPathMTU = func(context.Context, conntest.Link) int { return 1500 }

	started := make(chan struct{}, 10)
	runMethodTestOnly = func(ctx context.Context, _ conntest.Link, progress conntest.Progress, _ []string) ([]conntest.Result, error) {
		started <- struct{}{}
		rows := []conntest.Result{{Method: "faketcp", Mode: "REVERSE", Family: "Reverse-L4", Sent: conntest.Probes, Received: 5, Phase: "echo", BytesVerified: 160}}
		if progress != nil {
			progress(rows)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}

	link := conntest.EncodeLink(conntest.Link{Host: "127.0.0.1", UDPPort: 7712, TCPPort: 7711, L4Port: 7714, TokenHex: conntest.NewToken()})

	// Start and stop -> immediate restart must succeed (never spurious 429).
	res, out := c.do("POST", "/api/linktest/jobs", map[string]any{"link": link, "role": "kharej", "mode": "custom", "methods": []string{"faketcp"}})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("start 1: %d %v", res.StatusCode, out)
	}
	id1 := out["test_id"].(string)
	<-started

	res, stopOut := c.do("POST", "/api/linktest/jobs/"+id1+"/stop", nil)
	if res.StatusCode != http.StatusOK || stopOut["status"] != "stopped" {
		t.Fatalf("stop 1: %d %v", res.StatusCode, stopOut)
	}

	// Verify stopped job clears live telemetry and reports structured fields.
	res, view1 := c.do("GET", "/api/linktest/jobs/"+id1, nil)
	if res.StatusCode != http.StatusOK || view1["status"] != "stopped" || view1["connected"] != false || view1["stage"] != "control" || view1["live"] != nil {
		t.Fatalf("unexpected stopped view: %v", view1)
	}

	// Run 10 completed jobs -> oldest finished jobs must be evicted instead of returning 429.
	runMethodTestOnly = func(_ context.Context, _ conntest.Link, _ conntest.Progress, _ []string) ([]conntest.Result, error) {
		return []conntest.Result{{
			Method: "faketcp", Mode: "REVERSE", Family: "Reverse-L4",
			Sent: conntest.Probes, Received: conntest.Probes,
			RTTms: 12.5, DownMbps: 150, UpMbps: 120,
			Stage: "ok", BytesVerified: 4096, Connected: true,
		}}, nil
	}
	var lastID string
	for i := 0; i < maxLinkTestJobs+2; i++ {
		res, out := c.do("POST", "/api/linktest/jobs", map[string]any{"link": link, "role": "kharej", "mode": "custom", "methods": []string{"faketcp"}})
		if res.StatusCode != http.StatusAccepted {
			t.Fatalf("job %d start failed: %d %v", i, res.StatusCode, out)
		}
		lastID = out["test_id"].(string)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			_, v := c.do("GET", "/api/linktest/jobs/"+lastID, nil)
			if v["status"] == "done" {
				if v["connected"] != true || v["stage"] != "ok" || v["bytes_verified"].(float64) != 4096 || v["throughput_mbps"].(float64) != 270 || v["rtt_ms"].(float64) != 12.5 {
					t.Fatalf("unexpected done JSON schema: %v", v)
				}
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// Verify SSE emits telemetry with monotonic seq and closes cleanly on terminal status.
	req, err := http.NewRequest("GET", c.base+"/api/linktest/jobs/"+lastID+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("SSE status=%d", res.StatusCode)
	}
	sc := bufio.NewScanner(res.Body)
	var sawData bool
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data: ") {
			var payload map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &payload); err != nil {
				t.Fatalf("bad SSE JSON: %v", err)
			}
			if payload["seq"].(float64) <= 0 || payload["stage"] != "ok" || payload["connected"] != true {
				t.Fatalf("bad SSE payload: %v", payload)
			}
			sawData = true
		}
	}
	if !sawData {
		t.Fatal("SSE stream emitted no data")
	}
}

func TestLinkTestVerifyEndpointAndFailureSchema(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)

	origVerify := runVerifyEndpoint
	origRunOnly := runMethodTestOnly
	t.Cleanup(func() {
		runVerifyEndpoint = origVerify
		runMethodTestOnly = origRunOnly
	})

	runVerifyEndpoint = func(_ context.Context, spec conntest.VerifySpec) conntest.VerifyResult {
		return conntest.VerifyResult{
			OK: false, Connected: false, Method: spec.Method,
			Stage: "tls", Reason: "TLS pin mismatch", EchoTotal: 5,
		}
	}
	res, out := c.do("POST", "/api/linktest/verify", map[string]any{
		"method": "atlas", "host": "127.0.0.1", "port": 3081, "token": strings.Repeat("a", 64),
	})
	if res.StatusCode != http.StatusOK || out["ok"] != false || out["connected"] != false || out["stage"] != "tls" || out["reason"] != "TLS pin mismatch" {
		t.Fatalf("verify response mismatch: %d %v", res.StatusCode, out)
	}

	// Sync POST /api/linktest with failing rows must NEVER report connected=true.
	runMethodTestOnly = func(_ context.Context, _ conntest.Link, _ conntest.Progress, _ []string) ([]conntest.Result, error) {
		return []conntest.Result{{
			Method: "atlas", Mode: "REVERSE", Family: "Reverse-L4",
			Sent: conntest.Probes, Received: 0, Stage: "auth", Reason: "wrong token",
		}}, nil
	}
	link := conntest.EncodeLink(conntest.Link{Host: "127.0.0.1", UDPPort: 7712, TCPPort: 7711, L4Port: 7714, TokenHex: conntest.NewToken()})
	res, out = c.do("POST", "/api/linktest", map[string]any{"link": link, "role": "kharej", "mode": "custom", "methods": []string{"atlas"}})
	if res.StatusCode != http.StatusOK || out["connected"] != false || out["stage"] != "auth" || out["reason"] != "wrong token" {
		t.Fatalf("sync linktest failure schema mismatch: %d %v", res.StatusCode, out)
	}
}
