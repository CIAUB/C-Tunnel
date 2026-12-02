package agent

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/netscore"
	"ctunnel/pkg/tunnel"
)

// Fixed-size authenticated status query. Requests have no side effects. The
// response is bound to a fresh challenge, sender role and configured path.
const (
	pathIDSize    = 16
	pathNonceSize = 16
	pathBodySize  = pathIDSize + pathNonceSize + 5
	pathFrameSize = pathBodySize + 16
)

type pathOffer struct {
	Active, Want   tunnel.Selection
	Healthy, Ready bool
}
type pathIdentity struct {
	id   [pathIDSize]byte
	key  [32]byte
	role byte
}

func identity(tc catalog.TunnelConfig) (p pathIdentity, ok bool) {
	if len(tc.Token) != 64 || tc.PathCount() < 1 || tc.PathCount() > 8 {
		return p, false
	}
	if tc.Role == "kharej" {
		p.role = 1
	} else if tc.Role != "iran" {
		return p, false
	}
	backupPort := tc.BackupPort
	if tc.BackupMethod != "" && backupPort == 0 {
		if b, err := tunnel.BackupConfig(tc); err == nil {
			backupPort = b.Port
		}
	}
	h := hmac.New(sha256.New, []byte(tc.Token))
	fmt.Fprintf(h, "ctunnel/path-control/v1|%s|%d|%s|%d|", tc.Method, tc.Port, tc.BackupMethod, backupPort)
	for i := 0; i < tc.PathCount(); i++ {
		l, r := tc.PathIPs(i)
		a, ea := netip.ParseAddr(l)
		b, eb := netip.ParseAddr(r)
		if ea != nil || eb != nil || a.IsUnspecified() || b.IsUnspecified() || a.IsMulticast() || b.IsMulticast() {
			return p, false
		}
		if tc.Role == "kharej" {
			a, b = b, a
		}
		fmt.Fprintf(h, "%s,%s|", a.Unmap(), b.Unmap())
	}
	copy(p.key[:], h.Sum(nil))
	id := hmac.New(sha256.New, p.key[:])
	id.Write([]byte("lookup"))
	copy(p.id[:], id.Sum(nil))
	return p, true
}
func (p pathIdentity) seal(b []byte) {
	h := hmac.New(sha256.New, p.key[:])
	h.Write(b[:pathBodySize])
	copy(b[pathBodySize:], h.Sum(nil))
}
func (p pathIdentity) valid(b []byte) bool {
	if len(b) != pathFrameSize {
		return false
	}
	h := hmac.New(sha256.New, p.key[:])
	h.Write(b[:pathBodySize])
	return hmac.Equal(h.Sum(nil)[:16], b[pathBodySize:])
}
func pack(s tunnel.Selection) byte {
	v := byte(s.Path)
	if s.Backup {
		v |= 128
	}
	return v
}
func unpack(v byte) tunnel.Selection { return tunnel.Selection{Path: int(v & 127), Backup: v&128 != 0} }

type routeKey struct {
	local, remote netip.Addr
	id            [pathIDSize]byte
	path          byte
}
type permit struct {
	identity pathIdentity
	name     string
}
type pathHub struct {
	mu        sync.RWMutex
	port      int
	listeners map[netip.Addr]*net.UDPConn
	routes    map[routeKey]permit
	offers    map[string]pathOffer
	failed    map[netip.Addr]bool
}

func newPathHub(port int) *pathHub {
	return &pathHub{port: port, listeners: map[netip.Addr]*net.UDPConn{}, offers: map[string]pathOffer{}, failed: map[netip.Addr]bool{}}
}
func (h *pathHub) refresh(tcs []catalog.TunnelConfig) {
	r := map[routeKey]permit{}
	addrs := map[netip.Addr]bool{}
	names := map[string]bool{}
	for _, tc := range tcs {
		if tc.PathCount() <= 1 && tc.BackupMethod == "" {
			continue
		}
		p, ok := identity(tc)
		if !ok {
			continue
		}
		names[tc.Name] = true
		for i := 0; i < tc.PathCount(); i++ {
			l, v := tc.PathIPs(i)
			local, _ := netip.ParseAddr(l)
			remote, _ := netip.ParseAddr(v)
			key := routeKey{local.Unmap(), remote.Unmap(), p.id, byte(i)}
			if _, duplicate := r[key]; duplicate {
				r[key] = permit{}
			} else {
				r[key] = permit{p, tc.Name}
			}
			addrs[key.local] = true
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.routes = r
	for n := range h.offers {
		if !names[n] {
			delete(h.offers, n)
		}
	}
	for ip, s := range h.listeners {
		if !addrs[ip] {
			s.Close()
			delete(h.listeners, ip)
		}
	}
	for ip := range h.failed {
		if !addrs[ip] {
			delete(h.failed, ip)
		}
	}
	for ip := range addrs {
		if h.listeners[ip] != nil {
			continue
		}
		s, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(h.port))))
		if err != nil {
			if !h.failed[ip] {
				log.Printf("failover control on %s:%d: %v", ip, h.port, err)
				h.failed[ip] = true
			}
			continue
		}
		delete(h.failed, ip)
		h.listeners[ip] = s
		go h.serve(ip, s)
	}
}
func (h *pathHub) publish(name string, o pathOffer) { h.mu.Lock(); h.offers[name] = o; h.mu.Unlock() }
func (h *pathHub) withdraw(name string)             { h.mu.Lock(); delete(h.offers, name); h.mu.Unlock() }

func (h *pathHub) serve(local netip.Addr, c *net.UDPConn) {
	var buf [pathFrameSize + 1]byte
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		if n != pathFrameSize {
			continue
		}
		b := buf[:n]
		var id [pathIDSize]byte
		copy(id[:], b)
		const offset = pathIDSize + pathNonceSize
		h.mu.RLock()
		p := h.routes[routeKey{local, from.Addr().Unmap(), id, b[offset+1]}]
		o, enabled := h.offers[p.name]
		h.mu.RUnlock()
		if !enabled || p.name == "" || b[offset] != 1-p.identity.role || !p.identity.valid(b) {
			continue
		}
		b[offset] = 2 + p.identity.role
		b[offset+2] = pack(o.Active)
		b[offset+3] = pack(o.Want)
		b[offset+4] = 0
		if o.Healthy {
			b[offset+4] |= 1
		}
		if o.Ready {
			b[offset+4] |= 2
		}
		p.identity.seal(b)
		_, _ = c.WriteToUDPAddrPort(b, from)
	}
}

type pathReport struct {
	health netscore.EndpointScore
	peer   pathOffer
	heard  bool
}

func (h *pathHub) sample(tc catalog.TunnelConfig) []pathReport {
	scores := make([]pathReport, tc.PathCount())
	p, ok := identity(tc)
	if !ok {
		return scores
	}
	var wg sync.WaitGroup
	for i := range scores {
		wg.Go(func() {
			local, remote := tc.PathIPs(i)
			a, _ := netip.ParseAddr(local)
			b, _ := netip.ParseAddr(remote)
			h.mu.RLock()
			allowed := h.routes[routeKey{a.Unmap(), b.Unmap(), p.id, byte(i)}].name == tc.Name
			h.mu.RUnlock()
			if allowed {
				scores[i] = h.sampleOne(tc, p, i)
			}
			if !scores[i].heard && tc.PathCount() > 1 {
				scores[i].health = netscore.ScorePair(local, remote)
			}
		})
	}
	wg.Wait()
	return scores
}
func (h *pathHub) sampleOne(tc catalog.TunnelConfig, p pathIdentity, i int) pathReport {
	local, remote := tc.PathIPs(i)
	report := pathReport{}
	port := h.port
	c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(local)}, &net.UDPAddr{IP: net.ParseIP(remote), Port: port})
	if err != nil {
		return report
	}
	defer c.Close()
	var samples []time.Duration
	const offset = pathIDSize + pathNonceSize
	for range 3 {
		var q [pathFrameSize]byte
		copy(q[:], p.id[:])
		nonce := q[pathIDSize:offset]
		_, _ = rand.Read(nonce)
		q[offset] = p.role
		q[offset+1] = byte(i)
		p.seal(q[:])
		start := time.Now()
		_ = c.SetDeadline(start.Add(600 * time.Millisecond))
		if _, err = c.Write(q[:]); err != nil {
			continue
		}
		var b [pathFrameSize + 1]byte
		// An old or unrelated reply never satisfies this sample's challenge.
		for {
			n, err := c.Read(b[:])
			if err != nil {
				break
			}
			if n != pathFrameSize || !bytes.Equal(b[:offset], q[:offset]) || b[offset] != 3-p.role || b[offset+1] != byte(i) || !p.valid(b[:n]) {
				continue
			}
			active, want := unpack(b[offset+2]), unpack(b[offset+3])
			if active.Path >= tc.PathCount() || want.Path >= tc.PathCount() || ((active.Backup || want.Backup) && tc.BackupMethod == "") {
				break
			}
			report.peer = pathOffer{Active: active, Want: want, Healthy: b[offset+4]&1 != 0, Ready: b[offset+4]&2 != 0}
			report.heard = true
			samples = append(samples, time.Since(start))
			break
		}
	}
	report.health = netscore.FromSamples(remote, samples, 3)
	return report
}

// A transport or forwarded port takes precedence over the optional control socket.
// Listeners in older engines may bind the wildcard address.
func portNeeded(configs []catalog.TunnelConfig, port int) bool {
	want := strconv.Itoa(port)
	for _, tc := range configs {
		if tc.Port == port || tc.BackupPort == port {
			return true
		}
		if tc.BackupMethod != "" && tc.BackupPort == 0 {
			if b, err := tunnel.BackupConfig(tc); err == nil && b.Port == port {
				return true
			}
		}
		if tc.Role == "iran" {
			for _, f := range tc.Ports {
				p, _, _ := strings.Cut(f, "=")
				if p == want {
					return true
				}
			}
		}
	}
	return false
}
