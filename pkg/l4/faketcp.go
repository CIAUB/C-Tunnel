package l4

import (
	"context"
	"net"
	"time"

	"ctunnel/pkg/faketcp"
)

func fakeTCPOptions(cfg *Config) *faketcp.Options {
	prof := cfg.tuning()
	return &faketcp.Options{
		Padding:           cfg.Padding,
		KeepAliveInterval: 10 * time.Second,
		IdleTimeout:       35 * time.Second,
		DialTimeout:       handshakeTimeout,
		ReadBuffer:        prof.kcpSockBuf,
		WriteBuffer:       prof.kcpSockBuf,
		LocalAddr:         cfg.Path.UDPSource(0),
	}
}

func fakeTCPStreamConfig(cfg *Config) faketcp.StreamConfig {
	prof := cfg.tuning()
	return faketcp.StreamConfig{
		MTU:      faketcp.DefaultMTU,
		Window:   prof.kcpWindow,
		Interval: prof.kcpInterval,
	}
}

type fakeTCPListener struct {
	ln *faketcp.StreamListener
}

func (l *fakeTCPListener) Accept() (net.Conn, error) { return l.ln.Accept() }
func (l *fakeTCPListener) Close() error              { return l.ln.Close() }

func listenFakeTCP(cfg *Config, addr string) (listener, error) {
	ln, err := faketcp.ListenStream(addr, cfg.Token, fakeTCPOptions(cfg), fakeTCPStreamConfig(cfg))
	if err != nil {
		return nil, err
	}
	return &fakeTCPListener{ln: ln}, nil
}

func dialFakeTCP(ctx context.Context, cfg *Config, addr string) (net.Conn, error) {
	return faketcp.DialStream(ctx, addr, cfg.Token, fakeTCPOptions(cfg), fakeTCPStreamConfig(cfg))
}
