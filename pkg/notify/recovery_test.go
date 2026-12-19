package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

// All requests, including those from a newly loaded bot, terminate locally.
func recoveryRig(t *testing.T, handler http.HandlerFunc) *Notifier {
	t.Helper()
	prevBase, prevCfg, prevState, prevStatus := APIBase, ConfigPath, StatePath, StatusPath
	t.Cleanup(func() { APIBase, ConfigPath, StatePath, StatusPath = prevBase, prevCfg, prevState, prevStatus })
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	APIBase = srv.URL
	r := newRig(t, func(c *Config) { c.PremiumEmoji = "off" })
	r.n.reload()
	return r.n
}
func runPoller(t *testing.T, n *Notifier) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); n.poller(ctx) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("poller did not release its long poll")
		}
	}
	t.Cleanup(stop)
	return stop
}

type bootTransport struct {
	fallback http.RoundTripper
	polls    atomic.Int32
}

func (b *bootTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/getUpdates") {
		switch b.polls.Add(1) {
		case 1:
			return nil, &net.DNSError{Err: "network not ready", IsTemporary: true}
		case 2:
			return nil, tls.RecordHeaderError{Msg: "TLS setup failed"}
		case 3:
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
	}
	return b.fallback.RoundTrip(req)
}
func (b *bootTransport) CloseIdleConnections() { b.fallback.(*http.Transport).CloseIdleConnections() }

func startUpdate(w http.ResponseWriter, id int) {
	fmt.Fprintf(w, `{"ok":true,"result":[{"update_id":%d,"message":{"chat":{"id":424242},"from":{"id":424242},"text":"/start"}}]}`, id)
}

func TestPollerRecoversAfterNetworkBootAndConflict(t *testing.T) {
	var polls, sent atomic.Int32
	done := make(chan struct{}, 1)
	n := recoveryRig(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			var q struct{ Offset int64 }
			json.NewDecoder(r.Body).Decode(&q)
			switch polls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, `{"ok":false,"error_code":409,"description":"another poller"}`)
			case 2:
				if q.Offset != 0 {
					t.Errorf("offset after failed connection = %d", q.Offset)
				}
				startUpdate(w, 75)
			default:
				if q.Offset != 76 || sent.Load() != 2 {
					t.Errorf("lost /start: offset=%d sends=%d", q.Offset, sent.Load())
				}
				select {
				case done <- struct{}{}:
				default:
				}
				<-r.Context().Done()
			}
		case strings.HasSuffix(r.URL.Path, "/setMyCommands"):
			if sent.Load() < 2 {
				t.Error("command registration blocked /start")
			}
			fmt.Fprint(w, `{"ok":true,"result":true}`)
		default:
			if sent.Add(1) == 1 {
				w.WriteHeader(503)
				return
			}
			fmt.Fprint(w, `{"ok":true,"result":{"message_id":1}}`)
		}
	})
	tr := &bootTransport{fallback: n.bot.hc.Transport}
	n.bot.hc.Transport = tr
	n.bot.hc.Timeout = 700 * time.Millisecond
	runPoller(t, n)
	select {
	case <-done:
	case <-time.After(26 * time.Second):
		t.Fatalf("no response after recovery (%d polls)", tr.polls.Load())
	}
}

func TestUpgradeAndTokenChangeResetCursor(t *testing.T) {
	var seq, sends atomic.Int32
	waiting := make(chan int, 4)
	n := recoveryRig(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			var q struct{ Offset int64 }
			json.NewDecoder(r.Body).Decode(&q)
			i := int(seq.Add(1))
			if i%2 == 1 {
				if q.Offset != 0 {
					t.Errorf("bot inherited offset %d", q.Offset)
				}
				startUpdate(w, 100-i)
			} else {
				if q.Offset != int64(102-i) {
					t.Errorf("offset %d after poll %d", q.Offset, i)
				}
				waiting <- i
				<-r.Context().Done()
			}
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/setMyCommands") {
			sends.Add(1)
		}
		fmt.Fprint(w, `{"ok":true,"result":{"message_id":1}}`)
	})
	wait := func(i int) {
		select {
		case got := <-waiting:
			if got != i || int(sends.Load()) != i/2 {
				t.Fatalf("poll %d sends %d", got, sends.Load())
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("stalled after poll %d", seq.Load())
		}
	}
	stop := runPoller(t, n)
	wait(2)
	stop()
	// The old instance has exited before the replacement reads the same store.
	fresh := New(n.StoreDir, nil, nil)
	fresh.reload()
	runPoller(t, fresh)
	wait(4)
	configure(t, func(c *Config) {
		c.Token = strings.Replace(testToken, "123456789", "987654321", 1)
		c.PremiumEmoji = "off"
	})
	now := time.Now().Add(time.Second)
	if err := os.Chtimes(ConfigPath, now, now); err != nil {
		t.Fatal(err)
	}
	fresh.reload()
	wait(6)
}

func TestStartAndRefreshDuringStalledHealthCheck(t *testing.T) {
	cfg, state, status := ConfigPath, StatePath, StatusPath
	t.Cleanup(func() { ConfigPath, StatePath, StatusPath = cfg, state, status })
	n := newRig(t, nil, kharej).n
	n.reload()
	release := make(chan struct{})
	var probes atomic.Int32
	n.Alive = func(catalog.TunnelConfig) bool {
		probes.Add(1)
		<-release
		return false
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	initial := n.startView(ctx, 424242)
	refresh, _ := n.press("m:", 424242)
	close(release)
	for {
		n.mu.Lock()
		busy := n.startBusy
		n.mu.Unlock()
		if !busy {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("menu probe failed to finish")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if probes.Load() != 1 || initial.Text == "" || len(initial.Rows) == 0 || initial.Text != refresh.Text {
		t.Errorf("expected a single pending check with a usable refresh button, probes=%d", probes.Load())
	}
}
