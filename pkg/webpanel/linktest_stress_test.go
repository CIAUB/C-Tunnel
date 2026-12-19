//go:build stress

package webpanel

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"ctunnel/pkg/conntest"
)

func TestPinnedPanelConnectionTest(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			client, store, _ := setup(t)
			client.login(store.PanelCode)
			res, listener := client.do("POST", "/api/linktest/server/start", map[string]any{"host": host})
			if res.StatusCode != http.StatusOK {
				t.Fatalf("start: %d", res.StatusCode)
			}
			defer client.do("POST", "/api/linktest/server/stop", nil)
			methods := []string{"ws", "wsmux", "wss", "wssmux", "quic-datagram", "atlas", "helios"}
			res, out := client.do("POST", "/api/linktest/jobs", map[string]any{
				"link": listener["link"], "role": "kharej", "local_ip": host,
				"mode": "custom", "methods": []string{"ws", "wsmux", "wss", "wssmux", "atlas", "helios", "quicgram"},
			})
			if res.StatusCode != http.StatusAccepted {
				t.Fatalf("job: %d", res.StatusCode)
			}
			for until := time.Now().Add(90 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
				res, job := client.do("GET", "/api/linktest/jobs/"+out["test_id"].(string), nil)
				if res.StatusCode != http.StatusOK || job["status"] == "error" {
					t.Fatalf("job failed: %v", job["error"])
				}
				if job["status"] != "done" {
					continue
				}
				data, err := json.Marshal(job["rows"])
				if err != nil {
					t.Fatal(err)
				}
				var rows []conntest.Result
				if err := json.Unmarshal(data, &rows); err != nil || len(rows) != len(methods) {
					t.Fatalf("invalid rows: %s", data)
				}
				for i, row := range rows {
					if row.Method != methods[i] || row.Status() != "ok" || row.UpMbps <= 0 || row.DownMbps <= 0 {
						t.Errorf("bad row %+v", row)
					}
					t.Logf("%s received=%d down=%.1f up=%.1f", row.Method, row.Received, row.DownMbps, row.UpMbps)
				}
				return
			}
			t.Fatal("job did not finish")
		})
	}
}
