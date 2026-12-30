package l4

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	kcpUDPMTU          = 1350
	kcpSocketBuffer    = 8 << 20
	kcpMaxFrame        = 65534
	kcpWriteChunk      = 16 << 10
	kcpPing            = 0xffff
	kcpLinger          = 1500 * time.Millisecond
	kcpLingerMin       = 200 * time.Millisecond
	kcpLingerInterval  = 40
	kcpFastInterval    = 10
	kcpIdleInterval    = 500
	kcpIdleSwitchAfter = 1 * time.Second
	smuxHeaderSize     = 8
)

var (
	kcpKeepalive = 15 * time.Second
	kcpDead      = time.Duration(1<<63 - 1)
)

// kcpConn carries one byte stream over one KCP session (the udp transport).
// Frames carry a 2-byte length: 0x0000 ends a direction (FIN), and 0xffff is a
// keepalive frame that keeps NAT mappings open and verifies the peer is still
// alive while idle.
type kcpConn struct {
	*kcp.UDPSession

	rmu    sync.Mutex
	left   int
	eof    bool
	rhdr   [2]byte
	rpos   int
	lastRx time.Time

	dmu      sync.Mutex
	deadline time.Time

	wmu     sync.Mutex
	wclosed bool
	whdr    [2]byte
	lastTx  time.Time

	closeOnce sync.Once
	done      chan struct{}
	wakeIdle  chan struct{}
	lmu       sync.Mutex
	aborted   bool
	linger    *time.Timer

	tmu        sync.Mutex
	slow       bool
	lastData   atomic.Int64
	lastTxData atomic.Int64
}

func newKCPConn(s *kcp.UDPSession) *kcpConn {
	now := time.Now()
	c := &kcpConn{
		UDPSession: s,
		lastRx:     now,
		lastTx:     now,
		done:       make(chan struct{}),
		wakeIdle:   make(chan struct{}, 1),
	}
	c.lastData.Store(now.UnixNano())
	go c.keepalive()
	return c
}

func (c *kcpConn) active() {
	select {
	case <-c.done:
		return
	default:
	}
	c.lastData.Store(time.Now().UnixNano())
	c.tmu.Lock()
	if c.slow {
		c.slow = false
		c.UDPSession.SetNoDelay(1, kcpFastInterval, 2, 1)
		select {
		case c.wakeIdle <- struct{}{}:
		default:
		}
	}
	c.tmu.Unlock()
}

func (c *kcpConn) idleTick() {
	if time.Since(time.Unix(0, c.lastData.Load())) < kcpIdleSwitchAfter {
		return
	}
	c.tmu.Lock()
	if !c.slow {
		c.slow = true
		c.UDPSession.SetNoDelay(1, kcpIdleInterval, 2, 1)
	}
	c.tmu.Unlock()
}

func (c *kcpConn) keepalive() {
	timer := time.NewTimer(kcpIdleSwitchAfter)
	defer timer.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-c.wakeIdle:
		case <-timer.C:
		}
		c.idleTick()
		c.wmu.Lock()
		if c.wclosed {
			c.wmu.Unlock()
			return
		}
		sinceTx := time.Since(c.lastTx)
		if sinceTx >= kcpKeepalive {
			binary.BigEndian.PutUint16(c.whdr[:], kcpPing)
			_, err := c.UDPSession.WriteBuffers([][]byte{c.whdr[:]})
			c.lastTx = time.Now()
			sinceTx = 0
			c.wmu.Unlock()
			if err != nil {
				return
			}
		} else {
			c.wmu.Unlock()
		}
		wait := max(50*time.Millisecond, kcpKeepalive-sinceTx)
		c.tmu.Lock()
		isSlow := c.slow
		c.tmu.Unlock()
		if !isSlow {
			idleWait := max(50*time.Millisecond, kcpIdleSwitchAfter-time.Since(time.Unix(0, c.lastData.Load())))
			if idleWait < wait {
				wait = idleWait
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
	}
}

func (c *kcpConn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	c.deadline = t
	c.dmu.Unlock()
	if c.rmu.TryLock() {
		_ = c.UDPSession.SetReadDeadline(t)
		c.rmu.Unlock()
	}
	return nil
}

func (c *kcpConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.UDPSession.SetWriteDeadline(t)
}

func (c *kcpConn) sessionRead(p []byte) (int, error) {
	c.dmu.Lock()
	userDL := c.deadline
	c.dmu.Unlock()

	idleDL := c.lastRx.Add(3 * kcpKeepalive)
	dl := idleDL
	if !userDL.IsZero() && userDL.Before(idleDL) {
		dl = userDL
	}
	_ = c.UDPSession.SetReadDeadline(dl)
	n, err := c.UDPSession.Read(p)
	if err != nil && !userDL.IsZero() && userDL.Before(idleDL) {
		return n, err
	}
	if err != nil && !time.Now().Before(idleDL) {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func (c *kcpConn) nextFrame() error {
	for c.left == 0 && !c.eof {
		for c.rpos < 2 {
			n, err := c.sessionRead(c.rhdr[c.rpos:])
			c.rpos += n
			if err != nil && c.rpos < 2 {
				return err
			}
		}
		c.rpos = 0
		c.lastRx = time.Now()
		n := int(binary.BigEndian.Uint16(c.rhdr[:]))
		if n == 0 {
			c.eof = true
			continue
		}
		if n == kcpPing {
			continue
		}
		c.left = n
	}
	return nil
}

func (c *kcpConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if err := c.nextFrame(); err != nil {
		return 0, err
	}
	if c.eof && c.left == 0 {
		return 0, io.EOF
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.sessionRead(p)
	c.left -= n
	if n > 0 {
		c.lastRx = time.Now()
		c.active()
	}
	if c.eof && c.left == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

// idle drains any pending keepalive frames on a pooled connection and returns
// the duration since the last frame arrived from the peer (or kcpDead if closed).
func (c *kcpConn) idle() time.Duration {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	c.dmu.Lock()
	prev := c.deadline
	c.deadline = time.Now()
	c.dmu.Unlock()

	_ = c.nextFrame()

	c.dmu.Lock()
	c.deadline = prev
	c.dmu.Unlock()
	_ = c.UDPSession.SetReadDeadline(prev)

	if c.eof {
		return kcpDead
	}
	return time.Since(c.lastRx)
}

func (c *kcpConn) txActive() bool {
	last := c.lastTxData.Load()
	return last != 0 && time.Since(time.Unix(0, last)) < 250*time.Millisecond
}

func (c *kcpConn) Write(p []byte) (int, error) {
	c.active()
	c.lastTxData.Store(time.Now().UnixNano())
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed {
		return 0, net.ErrClosed
	}
	n := 0
	for len(p) > 0 {
		// Cap each WriteBuffers call to 16 KiB (~12 KCP segments) so flushing
		// never holds the KCP session mutex long enough to starve incoming
		// packets or reverse ACKs on bidirectional streams.
		k := min(len(p), kcpWriteChunk)
		binary.BigEndian.PutUint16(c.whdr[:], uint16(k))
		if _, err := c.UDPSession.WriteBuffers([][]byte{c.whdr[:], p[:k]}); err != nil {
			return n, err
		}
		n += k
		p = p[k:]
	}
	c.lastTx = time.Now()
	return n, nil
}

func (c *kcpConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed {
		return nil
	}
	c.wclosed = true
	var fin [2]byte
	_, err := c.UDPSession.WriteBuffers([][]byte{fin[:]})
	return err
}

func (c *kcpConn) stopLingerAndClose() {
	c.lmu.Lock()
	c.aborted = true
	if c.linger != nil {
		c.linger.Stop()
		c.linger = nil
	}
	c.lmu.Unlock()
	_ = c.UDPSession.Close()
}

func (c *kcpConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		s := c.UDPSession
		// Bound graceful shutdown even if a stalled writer still holds wmu.
		c.lmu.Lock()
		if !c.aborted {
			c.linger = time.AfterFunc(kcpLinger, func() {
				c.lmu.Lock()
				if c.aborted {
					c.lmu.Unlock()
					return
				}
				c.aborted = true
				c.linger = nil
				c.lmu.Unlock()
				_ = s.Close()
			})
		}
		c.lmu.Unlock()
		cwErr := c.CloseWrite()
		_ = c.SetReadDeadline(time.Now())
		if cwErr != nil {
			c.stopLingerAndClose()
			return
		}
		// Slow the KCP update tick while waiting for FIN delivery, and scale
		// linger to the session RTO (200ms..1500ms) instead of a fixed 10s.
		c.tmu.Lock()
		c.slow = true
		s.SetNoDelay(1, kcpLingerInterval, 2, 1)
		c.tmu.Unlock()
		linger := kcpLinger
		if rto := s.GetRTO(); rto > 0 {
			linger = min(kcpLinger, max(kcpLingerMin, 2*time.Duration(rto)*time.Millisecond))
		}
		c.lmu.Lock()
		if !c.aborted && c.linger != nil {
			c.linger.Reset(linger)
		}
		c.lmu.Unlock()
	})
	return nil
}

// abort wakes a blocked writer before touching the framing lock. Closing the
// session directly also bypasses the application-level FIN and linger.
func (c *kcpConn) abort() {
	c.stopLingerAndClose()
	c.closeOnce.Do(func() { close(c.done) })
}

// idleKCPConn wraps a *kcp.UDPSession without spawning an extra goroutine so
// idle multiplexed/gaming KCP sessions back off their SystemTimedSched interval
// from 3-12ms (83-333 Hz) to kcpIdleInterval (2 Hz) after kcpIdleSwitchAfter,
// restoring fastInterval immediately on the next Read or Write.
type idleKCPConn struct {
	*kcp.UDPSession
	fastInterval int

	mu       sync.Mutex
	timer    *time.Timer
	closed   bool
	slow     atomic.Bool
	lastData atomic.Int64
}

func newIdleKCPConn(s *kcp.UDPSession, fastInterval int) *idleKCPConn {
	if fastInterval <= 0 {
		fastInterval = kcpFastInterval
	}
	now := time.Now().UnixNano()
	c := &idleKCPConn{
		UDPSession:   s,
		fastInterval: fastInterval,
	}
	c.lastData.Store(now)
	c.timer = time.AfterFunc(kcpIdleSwitchAfter, c.maybeIdle)
	return c
}

func (c *idleKCPConn) maybeIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	idleFor := time.Since(time.Unix(0, c.lastData.Load()))
	if idleFor < kcpIdleSwitchAfter {
		c.timer.Reset(kcpIdleSwitchAfter - idleFor)
		return
	}
	if !c.slow.Load() {
		c.slow.Store(true)
		c.UDPSession.SetNoDelay(1, kcpIdleInterval, 2, 1)
	}
}

func (c *idleKCPConn) wakeFast() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.slow.Swap(false) {
		c.UDPSession.SetNoDelay(1, c.fastInterval, 2, 1)
	}
	if c.timer != nil {
		c.timer.Reset(kcpIdleSwitchAfter)
	}
}

func (c *idleKCPConn) touch() {
	c.lastData.Store(time.Now().UnixNano())
	if c.slow.Load() {
		c.wakeFast()
	}
}

func (c *idleKCPConn) pathActive() bool {
	last := c.lastData.Load()
	return last != 0 && time.Since(time.Unix(0, last)) < 250*time.Millisecond
}

func (c *idleKCPConn) Read(p []byte) (int, error) {
	n, err := c.UDPSession.Read(p)
	// Ignore 8-byte smux NOP keepalive headers so idle sessions remain at 2 Hz.
	if n > smuxHeaderSize {
		c.touch()
	}
	return n, err
}

func (c *idleKCPConn) Write(p []byte) (int, error) {
	if len(p) > smuxHeaderSize {
		c.touch()
	}
	return c.UDPSession.Write(p)
}

func (c *idleKCPConn) stopTimer() {
	c.mu.Lock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.mu.Unlock()
}

func (c *idleKCPConn) Close() error {
	c.stopTimer()
	return c.UDPSession.Close()
}

func (c *idleKCPConn) abort() {
	c.stopTimer()
	_ = c.UDPSession.Close()
}
