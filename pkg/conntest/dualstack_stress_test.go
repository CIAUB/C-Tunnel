//go:build stress

package conntest

import (
	"context"
	"net"
	"testing"
	"time"

	"ctunnel/pkg/speedtest"
)

// Run in a private network namespace with loopback up and raw socket access.
func TestAllMethodsDualStack(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			r, err := ServeHost(ctx, host, 0, NewToken())
			if err != nil {
				t.Fatal(err)
			}
			if len(r.RawOpen) != len(RawProtocols) {
				t.Fatalf("raw protocols %v: %v", r.RawOpen, r.RawError)
			}
			addr, stop, err := speedtest.StartServer(net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			_, port, _ := net.SplitHostPort(addr)
			r.SetL4Port(FreeL4Port())
			link, err := DecodeLink(EncodeLink(r.TestLink(host, atoi(port))))
			if err != nil {
				t.Fatal(err)
			}
			got := make(chan Report, 1)
			r.SetCallbacks(nil, func(rep Report) { got <- rep })
			rows, err := Run(ctx, link, nil)
			if err != nil {
				t.Fatal(err)
			}
			methods := map[string]bool{}
			for _, row := range rows {
				t.Logf("%s %s rx=%d down=%.2f up=%.2f %s %s", row.Method, row.Status(), row.Received, row.DownMbps, row.UpMbps, row.Skipped, row.Error)
				if row.Status() != "ok" {
					t.Errorf("failed %s", row.Method)
					continue
				}
				methods[stripMethodPrefix(row.Method)] = true
			}
			if len(methods) != 21 {
				t.Errorf("tested %d/21", len(methods))
			}
			SendReport(ctx, link, rows, BestSettings(rows, 1500))
			select {
			case rep := <-got:
				if len(rep.Rows) != len(rows) {
					t.Error("incomplete report")
				}
			case <-time.After(5 * time.Second):
				t.Error("missing report")
			}
		})
	}
}
