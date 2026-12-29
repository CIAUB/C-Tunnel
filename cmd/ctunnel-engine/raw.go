package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"ctunnel/pkg/eoip"
)

// runRawBridge bridges a TAP device over raw IP: EoIP uses GRE (proto 47) exactly like
// RouterOS, EtherIP uses proto 97. Each engine filters by remote IP (and tunnel ID for
// EoIP), so several bridges can run on one server.
func runRawBridge(cfg config) error {
	family := "ip4"
	if local := net.ParseIP(cfg.localIP); local != nil && local.To4() == nil {
		family = "ip6"
	}
	proto, hlen := family+":47", eoip.HeaderLen
	if cfg.kind == "etherip" {
		proto, hlen = family+":97", eoip.EtherIPHeaderLen
	}
	remote := net.ParseIP(cfg.remoteIP)
	if remote == nil || (remote.To4() == nil) != (family == "ip6") {
		return fmt.Errorf("REMOTE_IP %q must match the local address family", cfg.remoteIP)
	}
	pc, err := net.ListenPacket(proto, cfg.path.LocalHost())
	if err != nil {
		return fmt.Errorf("open raw %s socket: %w", proto, err)
	}
	defer pc.Close()
	conn := pc.(*net.IPConn)
	forceBuffers(conn, socketBufferFor(cfg.profile))

	workers := workerCount(cfg.kind, cfg.profile)
	devs, closeDevs, err := openDevices(cfg, workers, false)
	if err != nil {
		return err
	}
	defer closeDevs()
	markReady(cfg)
	dst := &net.IPAddr{IP: remote}

	errc := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		d := devs[i%len(devs)]
		go func(dev *os.File) {
			out := make([]byte, hlen+maxPacket)
			for {
				n, err := dev.Read(out[hlen:])
				if err != nil {
					errc <- fmt.Errorf("read %s: %w", cfg.dev, err)
					return
				}
				if cfg.kind == "eoip" {
					eoip.PutHeader(out, cfg.tunnelID, n)
				} else {
					eoip.PutEtherIPHeader(out)
				}
				_, _ = conn.WriteToIP(out[:hlen+n], dst)
			}
		}(d)
		go func(dev *os.File) {
			buf := make([]byte, maxPacket)
			errBackoff := 10 * time.Millisecond
			for {
				// Go strips the IPv4 header on ip4:<proto> sockets.
				n, src, err := conn.ReadFromIP(buf)
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						errc <- err
						return
					}
					time.Sleep(errBackoff)
					errBackoff = min(errBackoff*2, 250*time.Millisecond)
					continue
				}
				errBackoff = 10 * time.Millisecond
				if !src.IP.Equal(remote) {
					continue
				}
				var frame []byte
				if cfg.kind == "eoip" {
					var id uint16
					id, frame, err = eoip.Decode(buf[:n])
					if err != nil || id != cfg.tunnelID {
						continue
					}
				} else if frame, err = eoip.DecodeEtherIP(buf[:n]); err != nil {
					continue
				}
				_, _ = dev.Write(frame)
			}
		}(d)
	}
	return <-errc
}
