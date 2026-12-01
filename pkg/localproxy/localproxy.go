// Ported from BackPack by Amin Mohammadi (AminMGMT), AGPL-3.0:
// https://github.com/AminMGMT/BackPack — see NOTICE.

// Package localproxy runs a built-in proxy on the tunnel's exit side, so a
// node can be its own backend: instead of forwarding to a separate service
// (xray, a panel, …) that has to be installed and kept running, the tunnel
// forwards to a proxy this binary serves itself.
//
// It is optional and off by default. The operator picks the port — nothing is
// assumed — and maps a forwarded port to 127.0.0.1:<that port> like any other
// backend, so the tunnel engine is untouched.
package localproxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"ctunnel/pkg/socks"
	"ctunnel/pkg/tunlisten"
)

// Kind is which proxy protocol to serve on the port.
type Kind string

const (
	SOCKS5 Kind = "socks5"
	HTTP   Kind = "http"
)

// BindScope controls whether the proxy also binds local tunnel addresses.
type BindScope string

const (
	BindLoopback BindScope = "loopback"
	BindTunnel   BindScope = "tunnel"
)

// Config is the persisted built-in-proxy configuration.
type Config struct {
	Enabled bool `json:"enabled"`
	// Type is "socks5" or "http".
	Type Kind `json:"type"`
	// Port is chosen by the operator; there is no default, so nothing starts
	// listening on a well-known port by surprise.
	Port int `json:"port"`
	// Legacy configurations omit BindScope and bind loopback and tunnel IPs.
	BindScope BindScope `json:"bind_scope,omitempty"`
	// Username/Password gate the proxy. Empty means no authentication — an
	// open proxy for anyone who can reach the Iran server's forwarded port,
	// since the tunnel token authenticates the servers, not the users of the
	// ports. Its destinations are limited either way (socks.Target).
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// Dir is where the config lives; a variable so tests can point it elsewhere.
var Dir = "/etc/ctunnel"

func path() string { return filepath.Join(Dir, "proxy.json") }

// EffectiveBindScope preserves the listener scope of older configurations.
func (c Config) EffectiveBindScope() BindScope {
	if c.BindScope == "" {
		return BindTunnel
	}
	return c.BindScope
}

// Validate checks a complete proxy configuration before enabling it.
func (c Config) Validate() error { return c.validate(false) }

func (c Config) validate(allowUnsetPort bool) error {
	if c.Type != SOCKS5 && c.Type != HTTP {
		return errors.New("proxy type must be socks5 or http")
	}
	if c.Port < 0 || c.Port > 65535 || (c.Port == 0 && !allowUnsetPort) {
		return errors.New("proxy port must be 1-65535")
	}
	if scope := c.EffectiveBindScope(); scope != BindLoopback && scope != BindTunnel {
		return errors.New("proxy bind scope must be loopback or tunnel")
	}
	if (c.Username == "") != (c.Password == "") {
		return errors.New("give both a username and a password, or neither")
	}
	if len(c.Username) > 255 || len(c.Password) > 255 {
		return errors.New("proxy username and password are at most 255 bytes each")
	}
	if c.Type == HTTP && strings.Contains(c.Username, ":") {
		return errors.New("HTTP proxy username cannot contain a colon")
	}
	return nil
}

// Load reads the config, defaulting to a disabled loopback proxy.
func Load() Config {
	fallback := Config{Type: SOCKS5, BindScope: BindLoopback}
	data, err := os.ReadFile(path())
	if errors.Is(err, os.ErrNotExist) {
		return fallback
	}
	if err != nil {
		log.Printf("read proxy settings: %v", err)
		return fallback
	}
	var c *Config
	if err := json.Unmarshal(data, &c); err != nil || c == nil {
		log.Printf("%s contains invalid proxy settings; proxy stays off", path())
		return fallback
	}
	// Earlier versions treated an omitted protocol as SOCKS5.
	if c.Type == "" {
		c.Type = SOCKS5
	}
	if err := c.validate(!c.Enabled); err != nil {
		log.Printf("%s contains invalid proxy settings; proxy stays off: %v", path(), err)
		return fallback
	}
	return *c
}

// Save persists the config (0600 — it may hold a password).
func Save(c Config) error {
	if err := c.validate(!c.Enabled); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeConfig(data)
}

func writeConfig(data []byte) error {
	if err := os.MkdirAll(Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(Dir, ".proxy-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path())
}

// authFunc turns the configured credentials into a checker, or nil for no-auth.
//
// Always compare both fields using fixed-length digests.
func (c Config) authFunc() socks.AuthFunc {
	if c.Username == "" && c.Password == "" {
		return nil
	}
	wantUser, wantPass := sha256.Sum256([]byte(c.Username)), sha256.Sum256([]byte(c.Password))
	return func(user, pass string) bool {
		gotUser, gotPass := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
		return subtle.ConstantTimeCompare(gotUser[:], wantUser[:])&
			subtle.ConstantTimeCompare(gotPass[:], wantPass[:]) == 1
	}
}

// Addr is the loopback address of the proxy.
func (c Config) Addr() string { return fmt.Sprintf("127.0.0.1:%d", c.Port) }

// Run serves the stored proxy configuration until ctx is cancelled.
func Run(ctx context.Context) error {
	c := Load()
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return Serve(ctx, c)
	}
	if !c.Enabled {
		return errors.New("built-in proxy is disabled")
	}
	return serve(ctx, c, func() error {
		conn, err := net.Dial("unixgram", socket)
		if err != nil {
			return fmt.Errorf("notify proxy readiness: %w", err)
		}
		defer conn.Close()
		_, err = conn.Write([]byte("READY=1"))
		return err
	})
}

// Serve runs a configured proxy, returning a loopback bind error to the caller.
func Serve(ctx context.Context, c Config) error { return serve(ctx, c, nil) }

func serve(ctx context.Context, c Config, ready func() error) error {
	if !c.Enabled {
		<-ctx.Done()
		return nil
	}
	if err := c.Validate(); err != nil {
		return err
	}
	log.Printf("built-in %s proxy on port %d", c.Type, c.Port)
	auth := c.authFunc()
	var httpHandler *httpProxy
	if c.Type == HTTP {
		transport := newForwardTransport()
		defer transport.CloseIdleConnections()
		httpHandler = &httpProxy{auth: auth, transport: transport}
	}
	return tunlisten.ServePrepared(ctx, c.Port, c.listenerHosts, func(lctx context.Context, ln net.Listener) (func(), error) {
		var run func()
		if httpHandler != nil {
			run = func() { httpHandler.serveListener(lctx, ln) }
		} else {
			udp := listenUDP(lctx, ln.Addr().String())
			run = func() {
				if err := socks.ServeListenerUDP(lctx, ln, auth, udp); err != nil {
					log.Printf("socks5 proxy on %s stopped: %v", ln.Addr(), err)
				}
			}
		}
		if ready != nil && ln.Addr().String() == c.Addr() {
			if err := ready(); err != nil {
				return nil, err
			}
		}
		return run, nil
	})
}
