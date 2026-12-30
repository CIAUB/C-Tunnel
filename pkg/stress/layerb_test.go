//go:build stress

package stress

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var (
	flagBackendTCPAddr = flag.String("stress.backend-tcp-addr", "", "listen address for TestLayerBBackend TCP echo server")
	flagBackendUDPAddr = flag.String("stress.backend-udp-addr", "", "optional listen address for TestLayerBBackend UDP echo server")
	flagDuration       = flag.Duration("stress.duration", 0, "optional run duration for TestLayerBBackend (0 = until SIGINT/SIGTERM)")

	flagTargetTCP = flag.String("stress.target-tcp", "", "target TCP address for TestLayerBLoadGen")
	flagTargetUDP = flag.String("stress.target-udp", "", "optional target UDP address for TestLayerBLoadGen")
	flagConns     = flag.Int("stress.conns", 5000, "target concurrent TCP connections for TestLayerBLoadGen")
	flagBindIPs   = flag.String("stress.bind-ips", "", "comma-separated source IPs for TestLayerBLoadGen")
)

func parseBindIPs(raw string) []net.IP {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []net.IP
	for part := range strings.SplitSeq(raw, ",") {
		ip := net.ParseIP(strings.TrimSpace(part))
		if ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

func TestLayerBBackend(t *testing.T) {
	if *flagBackendTCPAddr == "" && *flagBackendUDPAddr == "" {
		t.Skip("set -stress.backend-tcp-addr or -stress.backend-udp-addr to run TestLayerBBackend")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *flagDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *flagDuration)
		defer cancel()
	}

	var wg sync.WaitGroup
	var tcpAddrStr, udpAddrStr string
	var tcpConnsMu sync.Mutex
	tcpConns := make(map[net.Conn]struct{})
	var closing atomic.Bool

	if *flagBackendTCPAddr != "" {
		ln, err := net.Listen("tcp", *flagBackendTCPAddr)
		if err != nil {
			t.Fatalf("listen tcp backend %q: %v", *flagBackendTCPAddr, err)
		}
		tcpAddrStr = ln.Addr().String()
		defer func() {
			closing.Store(true)
			_ = ln.Close()
			tcpConnsMu.Lock()
			for c := range tcpConns {
				_ = c.Close()
			}
			tcpConnsMu.Unlock()
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				if closing.Load() {
					_ = c.Close()
					continue
				}
				tcpConnsMu.Lock()
				tcpConns[c] = struct{}{}
				tcpConnsMu.Unlock()
				wg.Add(1)
				go func(conn net.Conn) {
					defer wg.Done()
					defer func() {
						tcpConnsMu.Lock()
						delete(tcpConns, conn)
						tcpConnsMu.Unlock()
						_ = conn.Close()
					}()
					bp := stressIOBufPool.Get().(*[]byte)
					defer stressIOBufPool.Put(bp)
					buf := *bp
					for {
						_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
						n, rerr := conn.Read(buf)
						if n > 0 {
							if _, werr := conn.Write(buf[:n]); werr != nil {
								return
							}
						}
						if rerr != nil {
							return
						}
					}
				}(c)
			}
		}()
	}

	if *flagBackendUDPAddr != "" {
		pc, err := net.ListenPacket("udp", *flagBackendUDPAddr)
		if err != nil {
			t.Fatalf("listen udp backend %q: %v", *flagBackendUDPAddr, err)
		}
		udpAddrStr = pc.LocalAddr().String()
		defer pc.Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 8<<10)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
	}

	readyJSON, _ := json.Marshal(map[string]string{"tcp": tcpAddrStr, "udp": udpAddrStr})
	fmt.Printf("LAYERB_BACKEND_READY %s\n", readyJSON)

	<-ctx.Done()
	closing.Store(true)
	_ = waitWGTimeout(&wg, 5*time.Second)
}

type layerBSummary struct {
	PeakConns      int64   `json:"peak_conns"`
	BytesTx        int64   `json:"bytes_tx"`
	BytesRx        int64   `json:"bytes_rx"`
	ThroughputMiBS float64 `json:"throughput_mibs"`
	Errors         int64   `json:"errors"`
	UDPSent        int64   `json:"udp_sent"`
	UDPRecv        int64   `json:"udp_recv"`
	ElapsedSec     float64 `json:"elapsed_sec"`
}

func TestLayerBLoadGen(t *testing.T) {
	if *flagTargetTCP == "" && *flagTargetUDP == "" {
		t.Skip("set -stress.target-tcp or -stress.target-udp to run TestLayerBLoadGen")
	}

	ips := parseBindIPs(*flagBindIPs)
	start := time.Now()
	var peakConns, activeConns, bytesTx, bytesRx, errCount, udpSent, udpRecv atomic.Int64

	if *flagTargetTCP != "" {
		targetConns := max(1, *flagConns)
		soakCtx, soakCancel := context.WithTimeout(context.Background(), *flagSoak)
		var rampWG sync.WaitGroup
		sem := make(chan struct{}, min(128, targetConns))

	rampLoop:
		for i := range targetConns {
			select {
			case sem <- struct{}{}:
			case <-soakCtx.Done():
				break rampLoop
			}
			rampWG.Add(1)
			go func(idx int) {
				defer rampWG.Done()
				release := sync.OnceFunc(func() { <-sem })
				defer release()
				c, err := localDialerWithIPs(ips, idx, 5*time.Second).DialContext(soakCtx, "tcp", *flagTargetTCP)
				if err != nil {
					release()
					errCount.Add(1)
					return
				}
				defer c.Close()
				cur := activeConns.Add(1)
				updateMax(&peakConns, cur)
				defer activeConns.Add(-1)
				release()

				var msg [64]byte
				var rep [64]byte
				for soakCtx.Err() == nil {
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := c.Write(msg[:]); err != nil {
						errCount.Add(1)
						return
					}
					bytesTx.Add(int64(len(msg)))
					if _, err := io.ReadFull(c, rep[:]); err != nil {
						errCount.Add(1)
						return
					}
					bytesRx.Add(int64(len(rep)))
					tm := time.NewTimer(1 * time.Second)
					select {
					case <-soakCtx.Done():
						tm.Stop()
						return
					case <-tm.C:
					}
				}
			}(i)
		}

		// Sustained bulk throughput workers during soak.
		bulkWorkers := min(32, max(2, targetConns/64))
		for i := range bulkWorkers {
			rampWG.Add(1)
			go func(idx int) {
				defer rampWG.Done()
				bp := stressIOBufPool.Get().(*[]byte)
				defer stressIOBufPool.Put(bp)
				buf := *bp
				for soakCtx.Err() == nil {
					c, err := localDialerWithIPs(ips, idx+10000, 3*time.Second).DialContext(soakCtx, "tcp", *flagTargetTCP)
					if err != nil {
						errCount.Add(1)
						time.Sleep(20 * time.Millisecond)
						continue
					}
					for soakCtx.Err() == nil {
						_ = c.SetDeadline(time.Now().Add(2 * time.Second))
						n, err := c.Write(buf)
						if err != nil {
							errCount.Add(1)
							break
						}
						bytesTx.Add(int64(n))
						if _, err := io.ReadFull(c, buf[:n]); err != nil {
							errCount.Add(1)
							break
						}
						bytesRx.Add(int64(n))
					}
					_ = c.Close()
				}
			}(i)
		}

		if *flagTargetUDP != "" {
			udpWorkers := min(16, max(2, targetConns/128))
			raddr, err := net.ResolveUDPAddr("udp", *flagTargetUDP)
			if err != nil {
				errCount.Add(1)
				t.Logf("resolve udp target: %v", err)
			} else {
				for i := range udpWorkers {
					rampWG.Add(1)
					go func(idx int) {
						defer rampWG.Done()
						var laddr *net.UDPAddr
						if len(ips) > 0 {
							laddr = &net.UDPAddr{IP: ips[idx%len(ips)]}
						} else {
							laddr = localUDPAddr(idx)
						}
						uc, err := net.DialUDP("udp", laddr, raddr)
						if err != nil {
							errCount.Add(1)
							return
						}
						defer uc.Close()
						var pkt [128]byte
						var rep [256]byte
						for soakCtx.Err() == nil {
							_ = uc.SetDeadline(time.Now().Add(1 * time.Second))
							if _, err := uc.Write(pkt[:]); err != nil {
								errCount.Add(1)
								continue
							}
							udpSent.Add(1)
							if _, err := uc.Read(rep[:]); err != nil {
								errCount.Add(1)
								continue
							}
							udpRecv.Add(1)
						}
					}(i)
				}
			}
		}

		rampWG.Wait()
		soakCancel()

		// Chaos phase: slow readers, half-close flood, abrupt RST wave, reconnect churn.
		chaosDur := *flagChaos
		chaosCtx, chaosCancel := context.WithTimeout(context.Background(), chaosDur)
		var chaosWG sync.WaitGroup

		stallDur := min(10*time.Second, max(300*time.Millisecond, chaosDur*3/4))
		writeBound := min(12*time.Second, chaosDur)
		for i := range min(32, max(2, targetConns/64)) {
			chaosWG.Add(1)
			go func(idx int) {
				defer chaosWG.Done()
				c, err := localDialerWithIPs(ips, idx+20000, 3*time.Second).DialContext(chaosCtx, "tcp", *flagTargetTCP)
				if err != nil {
					errCount.Add(1)
					return
				}
				defer c.Close()
				doneSend := make(chan struct{})
				go func() {
					defer close(doneSend)
					bp := stressIOBufPool.Get().(*[]byte)
					defer stressIOBufPool.Put(bp)
					buf := *bp
					dl := time.Now().Add(writeBound)
					for chaosCtx.Err() == nil && time.Now().Before(dl) {
						_ = c.SetWriteDeadline(time.Now().Add(min(1*time.Second, time.Until(dl))))
						if _, err := c.Write(buf); err != nil {
							return
						}
					}
				}()
				tm := time.NewTimer(stallDur)
				select {
				case <-chaosCtx.Done():
					tm.Stop()
				case <-tm.C:
				}
				_ = c.Close()
				<-doneSend
			}(i)
		}

		for i := range min(256, max(4, targetConns/16)) {
			chaosWG.Add(1)
			go func(idx int) {
				defer chaosWG.Done()
				c, err := localDialerWithIPs(ips, idx+30000, 2*time.Second).DialContext(chaosCtx, "tcp", *flagTargetTCP)
				if err != nil {
					errCount.Add(1)
					return
				}
				defer c.Close()
				var payload [1024]byte
				_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Write(payload[:])
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				tm := time.NewTimer(min(4*time.Second, max(200*time.Millisecond, chaosDur/2)))
				select {
				case <-chaosCtx.Done():
					tm.Stop()
				case <-tm.C:
				}
			}(i)
		}

		for i := range min(256, max(4, targetConns/16)) {
			chaosWG.Add(1)
			go func(idx int) {
				defer chaosWG.Done()
				c, err := localDialerWithIPs(ips, idx+40000, 2*time.Second).DialContext(chaosCtx, "tcp", *flagTargetTCP)
				if err != nil {
					errCount.Add(1)
					return
				}
				var payload [512]byte
				_ = c.SetWriteDeadline(time.Now().Add(1 * time.Second))
				_, _ = c.Write(payload[:])
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				_ = c.Close()
			}(i)
		}

		for i := range min(32, max(4, targetConns/64)) {
			chaosWG.Add(1)
			go func(idx int) {
				defer chaosWG.Done()
				var msg [64]byte
				var rep [64]byte
				for chaosCtx.Err() == nil {
					c, err := localDialerWithIPs(ips, idx+50000, 1500*time.Millisecond).DialContext(chaosCtx, "tcp", *flagTargetTCP)
					if err != nil {
						errCount.Add(1)
						time.Sleep(10 * time.Millisecond)
						continue
					}
					_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
					if _, err := c.Write(msg[:]); err == nil {
						bytesTx.Add(int64(len(msg)))
						if _, err := io.ReadFull(c, rep[:]); err == nil {
							bytesRx.Add(int64(len(rep)))
						}
					}
					_ = c.Close()
				}
			}(i)
		}

		chaosWG.Wait()
		chaosCancel()
	} else if *flagTargetUDP != "" {
		raddr, err := net.ResolveUDPAddr("udp", *flagTargetUDP)
		if err != nil {
			t.Fatalf("resolve udp target: %v", err)
		}
		soakCtx, soakCancel := context.WithTimeout(context.Background(), *flagSoak)
		var wg sync.WaitGroup
		for i := range min(32, max(4, *flagConns/64)) {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				var laddr *net.UDPAddr
				if len(ips) > 0 {
					laddr = &net.UDPAddr{IP: ips[idx%len(ips)]}
				} else {
					laddr = localUDPAddr(idx)
				}
				uc, err := net.DialUDP("udp", laddr, raddr)
				if err != nil {
					errCount.Add(1)
					return
				}
				defer uc.Close()
				var pkt [128]byte
				var rep [256]byte
				for soakCtx.Err() == nil {
					_ = uc.SetDeadline(time.Now().Add(1 * time.Second))
					if _, err := uc.Write(pkt[:]); err != nil {
						errCount.Add(1)
						continue
					}
					udpSent.Add(1)
					if _, err := uc.Read(rep[:]); err != nil {
						errCount.Add(1)
						continue
					}
					udpRecv.Add(1)
				}
			}(i)
		}
		wg.Wait()
		soakCancel()
	}

	elapsed := max(time.Since(start).Seconds(), 0.001)
	sum := layerBSummary{
		PeakConns:      peakConns.Load(),
		BytesTx:        bytesTx.Load(),
		BytesRx:        bytesRx.Load(),
		ThroughputMiBS: round2(float64(bytesTx.Load()+bytesRx.Load()) / mib / elapsed),
		Errors:         errCount.Load(),
		UDPSent:        udpSent.Load(),
		UDPRecv:        udpRecv.Load(),
		ElapsedSec:     round2(elapsed),
	}
	raw, _ := json.Marshal(sum)
	fmt.Printf("LAYERB_LOADGEN %s\n", raw)
}
