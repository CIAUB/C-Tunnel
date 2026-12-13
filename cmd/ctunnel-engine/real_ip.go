package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"ctunnel/pkg/tunnel"
)

// The control socket accepts no configuration from the caller. Each connection
// asks the engine to read its own validated env and acknowledges the update.
func serveRealIPReload(cfg config, enabled *atomic.Bool) (func(), error) {
	if cfg.name == "" || tunnel.SanitizeName(cfg.name) != cfg.name {
		return nil, fmt.Errorf("invalid tunnel name for live reload")
	}
	path := tunnel.RealIPReloadSocket(cfg.name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if errors.Is(err, syscall.EADDRINUSE) {
		// A crashed process can leave a socket inode. Never unlink a socket
		// that still belongs to a running engine during a second start.
		check, dialErr := net.DialTimeout("unix", path, time.Second)
		if check != nil {
			check.Close()
		}
		info, statErr := os.Lstat(path)
		if errors.Is(dialErr, syscall.ECONNREFUSED) && statErr == nil && info.Mode()&os.ModeSocket != 0 {
			if removeErr := os.Remove(path); removeErr != nil {
				return nil, removeErr
			}
			ln, err = net.Listen("unix", path)
		}
	}
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			reply := "ok\n"
			updated, err := loadConfigWithOverrides(cfg.envPath, cfg.overrides)
			if err != nil || updated.name != cfg.name {
				reply = "invalid engine configuration\n"
			} else if _, fixed := cfg.overrides["SEND_REAL_CLIENT_IP"]; fixed {
				reply = "setting fixed by command-line override\n"
			} else {
				enabled.Store(updated.sendRealClientIP)
			}
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write([]byte(reply))
			conn.Close()
		}
	}()
	return func() { ln.Close(); <-done }, nil
}
