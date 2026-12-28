package notify

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"ctunnel/pkg/tgrelay"
)

// RelayRoutes returns all candidate routes through which an Iran server can
// reach a Kharej server's relay (L3/L2 tunnel IPs and L4 Unix sockets).
func RelayRoutes(storeDir string) []tgrelay.Route {
	return tgrelay.IranRoutes(storeDir)
}

// Via configures b so that when direct connections fail or when routes returns
// tunnel relay routes (on an Iran server), connections to api.telegram.org:443
// are dialed through those tunnel routes, caching the last working route.
func (b *Bot) Via(routes func() []tgrelay.Route) *Bot {
	if b == nil || routes == nil {
		return b
	}
	var mu sync.Mutex
	var good tgrelay.Route

	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = nil
	base.TLSHandshakeTimeout = 6 * time.Second
	base.IdleConnTimeout = 60 * time.Second
	base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 13*time.Second)
		defer cancel()
		list := routes()
		if len(list) == 0 {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		}
		mu.Lock()
		cached := good
		mu.Unlock()
		relayCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		defer stop()
		if cached.Addr != "" {
			for _, r := range list {
				if r == cached {
					if c, err := tgrelay.Dial(relayCtx, cached); err == nil {
						return c, nil
					}
					break
				}
			}
		}
		var lastErr error
		for _, r := range list {
			if relayCtx.Err() != nil {
				break
			}
			if r == cached {
				continue
			}
			c, err := tgrelay.Dial(relayCtx, r)
			if err == nil {
				mu.Lock()
				good = r
				mu.Unlock()
				return c, nil
			}
			lastErr = err
		}
		// Fallback to direct if all tunnel routes failed (e.g. if Telegram is reachable directly).
		if c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr); err == nil {
			return c, nil
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, &url.Error{Op: "dial", URL: addr, Err: net.ErrClosed}
	}
	b.hc = &http.Client{Timeout: 40 * time.Second, Transport: base, CheckRedirect: refuseRedirect}
	return b
}

// SendTest sends a test message using the saved config in ConfigPath, routing
// through storeDir's tunnels when this is an Iran server.
func SendTest(ctx context.Context, storeDir string) error {
	c, err := LoadConfig()
	if err != nil {
		return err
	}
	if !c.Configured() {
		return os.ErrNotExist
	}
	host, _ := os.Hostname()
	bot := NewBot(c.Token).Via(func() []tgrelay.Route { return RelayRoutes(storeDir) })
	defer bot.hc.CloseIdleConnections()
	lang := c.Lang
	if lang != "en" {
		lang = "fa"
	}
	text := tr(lang, "test", esc(host)) + "\n/start"
	n := New(storeDir, nil, nil)
	n.reload()
	defer func() {
		n.mu.Lock()
		if n.bot != nil {
			n.bot.hc.CloseIdleConnections()
		}
		n.mu.Unlock()
	}()
	if n.premiumEmojiEligible(bot) {
		n.ensureEmojiPack(ctx, bot)
		text = n.upgradeHTML(text)
	}
	_, err = bot.Send(ctx, c.ChatID, text, nil)
	return err
}
