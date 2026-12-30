// Package faketcp implements an authenticated, AEAD-encrypted transport framed
// inside realistic 20-byte TCP-like headers and TCP options over standard UDP
// sockets. It works across NATs, IPv4, and IPv6 without raw-socket privileges.
//
// Wire layout for every UDP datagram:
//
//	[0..19]   20-byte TCP-like header (SrcPort, DstPort, Seq, Ack, DataOff, Flags, Window, Checksum, Urgent)
//	[20..N-1] 4-byte-aligned TCP options (MSS/SACK/TS/WS on SYN/SYN-ACK; NOP/NOP/TS on data/control)
//	[N..]     Payload:
//	            SYN:     "FTCP" | ver(1) | unixSec(8) | cNonce(16) | cISN(4) | mac(16)
//	            SYN-ACK: sessionID(8) | sNonce(16) | mac(16)
//	            Data/ACK/FIN/RST:
//	                     sessionID(8) | seq64(8) | AES-256-GCM(key, nonce(seq64), plaintext, aad)
//	                     where plaintext = frameType(1) | padLen(1) | body | randomPad(padLen)
//
// Unauthenticated, replayed, expired, or checksum-corrupt packets are silently
// dropped without allocating session state or sending any reply.
package faketcp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	// TCP flags carried in byte 13 of the wire header.
	FlagFIN byte = 0x01
	FlagSYN byte = 0x02
	FlagRST byte = 0x04
	FlagPSH byte = 0x08
	FlagACK byte = 0x10

	baseHeaderLen = 20
	synOptLen     = 20 // MSS(4) + SACKPerm(2) + Timestamps(10) + WinScale(3) + NOP(1)
	dataOptLen    = 12 // NOP(1) + NOP(1) + Timestamps(10)
	maxHeaderLen  = 60

	wireMagic   = "FTCP"
	wireVersion = byte(1)

	synPayloadLen    = 4 + 1 + 8 + 16 + 4 + 16 // 49 bytes
	synAckPayloadLen = 8 + 16 + 16             // 40 bytes

	frameHandshakeACK = byte(1)
	frameEstablished  = byte(2)
	frameData         = byte(3)
	frameKeepAlive    = byte(4)
	frameFIN          = byte(5)
	frameRST          = byte(6)

	envelopeLen = 8 + 8 // sessionID(8) + seq64(8)
	gcmTagLen   = 16
	frameHdrLen = 2 // frameType(1) + padLen(1)

	// Overhead is the typical per-packet wire overhead on data packets (header + options + envelope + frame hdr + GCM tag).
	Overhead = baseHeaderLen + dataOptLen + envelopeLen + frameHdrLen + gcmTagLen // 66 bytes

	// DefaultMTU is the conservative IPv4/IPv6-safe KCP payload MTU over Fake TCP.
	DefaultMTU = 1300

	maxPacketBytes = 2048
	maxPadding     = 64

	defaultKeepAlive   = 10 * time.Second
	defaultIdleTimeout = 35 * time.Second
	defaultDialTimeout = 5 * time.Second
	defaultRetryEvery  = 200 * time.Millisecond
	halfOpenTTL        = 10 * time.Second
	maxHalfOpen        = 256
	defaultMaxSessions = 1024
	acceptQueueCap     = 64
	rxQueueCap         = 512
	replayWindowBits   = 64
	maxClockSkewSec    = 300
	synReplayCap       = 4096
)

var (
	ErrAuth        = errors.New("faketcp: authentication failed")
	ErrBadChecksum = errors.New("faketcp: header checksum mismatch")
	ErrBadHeader   = errors.New("faketcp: malformed tcp header")
	ErrClosed      = net.ErrClosed
	ErrHandshake   = errors.New("faketcp: handshake failed")
	ErrReplay      = errors.New("faketcp: replayed packet")
	ErrTimeout     = errors.New("faketcp: handshake timed out")
)

// Options tunes Fake TCP framing, keepalive, and resource limits.
type Options struct {
	Padding           int           // max random authenticated padding bytes per data frame (0..64)
	KeepAliveInterval time.Duration // interval between keepalive ACK frames (default 10s)
	IdleTimeout       time.Duration // close session if no authenticated packet arrives (default 35s)
	DialTimeout       time.Duration // default handshake timeout when ctx has no deadline (default 5s)
	RetryInterval     time.Duration // SYN/ACK retransmit interval during handshake (default 200ms)
	MaxSessions       int           // listener cap on concurrent sessions (default 1024)
	ReadBuffer        int           // optional UDP SO_RCVBUF size
	WriteBuffer       int           // optional UDP SO_SNDBUF size
	LocalAddr         *net.UDPAddr  // optional dialer local source bind address
	Now               func() time.Time
}

func (o *Options) withDefaults() Options {
	out := Options{}
	if o != nil {
		out = *o
	}
	if out.Padding < 0 {
		out.Padding = 0
	} else if out.Padding > maxPadding {
		out.Padding = maxPadding
	}
	if out.KeepAliveInterval <= 0 {
		out.KeepAliveInterval = defaultKeepAlive
	}
	if out.IdleTimeout <= 0 {
		out.IdleTimeout = defaultIdleTimeout
	}
	if out.DialTimeout <= 0 {
		out.DialTimeout = defaultDialTimeout
	}
	if out.RetryInterval <= 0 {
		out.RetryInterval = defaultRetryEvery
	}
	if out.MaxSessions <= 0 {
		out.MaxSessions = defaultMaxSessions
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	return out
}

// Header represents the 20-byte TCP-like wire header and its raw options bytes.
type Header struct {
	SrcPort  uint16
	DstPort  uint16
	SeqNum   uint32
	AckNum   uint32
	DataOff  uint8 // in 32-bit words (5..15)
	Flags    byte
	Window   uint16
	Checksum uint16
	Urgent   uint16
	Options  []byte
}

func buildSynOptions(tsVal, tsEcr uint32) [synOptLen]byte {
	var opt [synOptLen]byte
	// MSS = 1460
	opt[0], opt[1] = 2, 4
	binary.BigEndian.PutUint16(opt[2:4], 1460)
	// SACK-Permitted
	opt[4], opt[5] = 4, 2
	// Timestamps
	opt[6], opt[7] = 8, 10
	binary.BigEndian.PutUint32(opt[8:12], tsVal)
	binary.BigEndian.PutUint32(opt[12:16], tsEcr)
	// Window Scale = 7
	opt[16], opt[17], opt[18] = 3, 3, 7
	// NOP padding for 4-byte alignment
	opt[19] = 1
	return opt
}

func buildDataOptions(tsVal, tsEcr uint32) [dataOptLen]byte {
	var opt [dataOptLen]byte
	opt[0], opt[1] = 1, 1 // NOP, NOP
	opt[2], opt[3] = 8, 10
	binary.BigEndian.PutUint32(opt[4:8], tsVal)
	binary.BigEndian.PutUint32(opt[8:12], tsEcr)
	return opt
}

// Checksum computes the RFC 1071 ones'-complement checksum over a TCP-like frame
// with bytes [16..17] treated as zero.
func Checksum(pkt []byte) uint16 {
	var sum uint32
	n := len(pkt)
	for i := 0; i+1 < n; i += 2 {
		if i == 16 {
			continue
		}
		sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
	}
	if n%2 == 1 {
		sum += uint32(pkt[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// EncodeHeader writes a TCP-like header and options into dst, returning the header length.
func EncodeHeader(dst []byte, h Header) (int, error) {
	if len(h.Options)%4 != 0 || baseHeaderLen+len(h.Options) > maxHeaderLen {
		return 0, ErrBadHeader
	}
	hlen := baseHeaderLen + len(h.Options)
	if len(dst) < hlen {
		return 0, io.ErrShortBuffer
	}
	dataOff := uint8(hlen / 4)
	binary.BigEndian.PutUint16(dst[0:2], h.SrcPort)
	binary.BigEndian.PutUint16(dst[2:4], h.DstPort)
	binary.BigEndian.PutUint32(dst[4:8], h.SeqNum)
	binary.BigEndian.PutUint32(dst[8:12], h.AckNum)
	dst[12] = dataOff << 4
	dst[13] = h.Flags
	binary.BigEndian.PutUint16(dst[14:16], h.Window)
	dst[16], dst[17] = 0, 0
	binary.BigEndian.PutUint16(dst[18:20], h.Urgent)
	copy(dst[20:hlen], h.Options)
	return hlen, nil
}

// ParseHeader validates the header length and RFC 1071 checksum, returning the
// parsed header and the payload slice referencing pkt.
func ParseHeader(pkt []byte) (Header, []byte, error) {
	if len(pkt) < baseHeaderLen {
		return Header{}, nil, ErrBadHeader
	}
	dataOff := pkt[12] >> 4
	if dataOff < 5 || dataOff > 15 {
		return Header{}, nil, ErrBadHeader
	}
	hlen := int(dataOff) * 4
	if len(pkt) < hlen {
		return Header{}, nil, ErrBadHeader
	}
	wantSum := binary.BigEndian.Uint16(pkt[16:18])
	if got := Checksum(pkt); got != wantSum {
		return Header{}, nil, ErrBadChecksum
	}
	h := Header{
		SrcPort:  binary.BigEndian.Uint16(pkt[0:2]),
		DstPort:  binary.BigEndian.Uint16(pkt[2:4]),
		SeqNum:   binary.BigEndian.Uint32(pkt[4:8]),
		AckNum:   binary.BigEndian.Uint32(pkt[8:12]),
		DataOff:  dataOff,
		Flags:    pkt[13],
		Window:   binary.BigEndian.Uint16(pkt[14:16]),
		Checksum: wantSum,
		Urgent:   binary.BigEndian.Uint16(pkt[18:20]),
		Options:  pkt[baseHeaderLen:hlen],
	}
	return h, pkt[hlen:], nil
}

func finalizePacket(pkt []byte) {
	binary.BigEndian.PutUint16(pkt[16:18], Checksum(pkt))
}

// headerTSVal extracts TSval from the Timestamps TCP option if present.
func headerTSVal(opts []byte) uint32 {
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			return 0
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			return 0
		}
		l := int(opts[i+1])
		if l < 2 || i+l > len(opts) {
			return 0
		}
		if kind == 8 && l == 10 {
			return binary.BigEndian.Uint32(opts[i+2 : i+6])
		}
		i += l
	}
	return 0
}

func deriveAuthKey(token string) [32]byte {
	h := hmac.New(sha256.New, []byte(token))
	h.Write([]byte("ctunnel/faketcp/v1/auth"))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func macTag(key [32]byte, label string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte(label))
	h.Write([]byte{0})
	for _, p := range parts {
		h.Write(p)
		h.Write([]byte{0})
	}
	return h.Sum(nil)[:16]
}

func deriveSessionAEAD(authKey [32]byte, cNonce, sNonce []byte, sessionID uint64, isClient bool) (tx, rx cipher.AEAD, err error) {
	var idBuf [8]byte
	binary.BigEndian.PutUint64(idBuf[:], sessionID)
	mh := hmac.New(sha256.New, authKey[:])
	mh.Write([]byte("ctunnel/faketcp/v1/sess"))
	mh.Write(cNonce)
	mh.Write(sNonce)
	mh.Write(idBuf[:])
	master := mh.Sum(nil)

	makeKey := func(label string) ([32]byte, error) {
		kh := hmac.New(sha256.New, master)
		kh.Write([]byte(label))
		var k [32]byte
		copy(k[:], kh.Sum(nil))
		return k, nil
	}
	c2sKey, _ := makeKey("c2s")
	s2cKey, _ := makeKey("s2c")
	c2sBlock, err := aes.NewCipher(c2sKey[:])
	if err != nil {
		return nil, nil, err
	}
	c2sAEAD, err := cipher.NewGCM(c2sBlock)
	if err != nil {
		return nil, nil, err
	}
	s2cBlock, err := aes.NewCipher(s2cKey[:])
	if err != nil {
		return nil, nil, err
	}
	s2cAEAD, err := cipher.NewGCM(s2cBlock)
	if err != nil {
		return nil, nil, err
	}
	if isClient {
		return c2sAEAD, s2cAEAD, nil
	}
	return s2cAEAD, c2sAEAD, nil
}

// replayWindow implements a 64-packet sliding anti-replay bitmap.
type replayWindow struct {
	mu     sync.Mutex
	hasMax bool
	maxSeq uint64
	bitmap uint64
}

func (w *replayWindow) accept(seq uint64) bool {
	if seq == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.hasMax {
		w.hasMax = true
		w.maxSeq = seq
		w.bitmap = 1
		return true
	}
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= replayWindowBits {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maxSeq = seq
		return true
	}
	diff := w.maxSeq - seq
	if diff >= replayWindowBits {
		return false
	}
	bit := uint64(1) << diff
	if w.bitmap&bit != 0 {
		return false
	}
	w.bitmap |= bit
	return true
}

func (w *replayWindow) peekMax() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.maxSeq
}

var rxBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxPacketBytes)
		return &b
	},
}

type rxPacket struct {
	buf  *[]byte
	data []byte
	addr net.Addr
}

func tsMillis(now time.Time) uint32 {
	return uint32(now.UnixMilli() & 0xffffffff)
}

func randUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func randUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint64(b[:])
	if v == 0 {
		v = 1
	}
	return v
}

func randPort() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return uint16(32768 + int(binary.BigEndian.Uint16(b[:]))%28232)
}

func udpPortOf(addr net.Addr) uint16 {
	if ua, ok := addr.(*net.UDPAddr); ok && ua.Port > 0 && ua.Port <= 65535 {
		return uint16(ua.Port)
	}
	return 0
}

func makeAAD(dst, pkt []byte, hlen int, sessionID, seq64 uint64) []byte {
	// Exclude checksum bytes [16..17] (filled after sealing) and Src/Dst ports
	// can stay bound via header bytes 4..15 + 18..hlen + sessionID + seq64.
	// Excluding Src/Dst ports also lets NAT port rebinding survive seamlessly
	// while still authenticating Flags, DataOff, Window, Seq, Ack, Options, ID, and Seq64.
	aad := dst[:0]
	aad = append(aad, pkt[4:16]...)
	aad = append(aad, pkt[18:hlen]...)
	aad = binary.BigEndian.AppendUint64(aad, sessionID)
	aad = binary.BigEndian.AppendUint64(aad, seq64)
	return aad
}

func buildNonce(seq64 uint64, isClient bool) [12]byte {
	var n [12]byte
	if isClient {
		n[0] = 0x43 // 'C'
	} else {
		n[0] = 0x53 // 'S'
	}
	n[1] = 0x54 // 'T'
	binary.BigEndian.PutUint64(n[4:12], seq64)
	return n
}

// Session represents one authenticated Fake TCP session implementing net.PacketConn.
// It intentionally does NOT embed *net.UDPConn so kcp-go always invokes our
// framed ReadFrom/WriteTo hooks instead of bypassing them on Linux batch paths.
type Session struct {
	id         uint64
	isClient   bool
	parent     *Listener
	raw        *net.UDPConn
	opts       Options
	tx         cipher.AEAD
	rx         cipher.AEAD
	localPort  uint16
	remotePort uint16

	txSeq64 atomic.Uint64
	tcpSeq  atomic.Uint32
	tcpAck  atomic.Uint32
	peerTS  atomic.Uint32
	lastRX  atomic.Int64
	lastTX  atomic.Int64
	remote  atomic.Value // stores *net.UDPAddr

	txMu  sync.Mutex
	wbuf  []byte
	ptBuf []byte

	rxMu   sync.Mutex
	rxCh   chan rxPacket
	drops  atomic.Uint64
	sent   atomic.Uint64
	rDead  atomic.Int64
	wDead  atomic.Int64
	deadCh chan struct{}

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

func newSession(id uint64, isClient bool, parent *Listener, raw *net.UDPConn, remote *net.UDPAddr, tx, rx cipher.AEAD, seq, ack uint32, opts Options) *Session {
	lp := udpPortOf(raw.LocalAddr())
	if lp == 0 {
		lp = randPort()
	}
	rp := udpPortOf(remote)
	if rp == 0 {
		rp = 443
	}
	s := &Session{
		id:         id,
		isClient:   isClient,
		parent:     parent,
		raw:        raw,
		opts:       opts,
		tx:         tx,
		rx:         rx,
		localPort:  lp,
		remotePort: rp,
		wbuf:       make([]byte, 0, maxPacketBytes),
		ptBuf:      make([]byte, maxPacketBytes),
		rxCh:       make(chan rxPacket, rxQueueCap),
		deadCh:     make(chan struct{}),
		done:       make(chan struct{}),
	}
	s.tcpSeq.Store(seq)
	s.tcpAck.Store(ack)
	now := opts.Now().UnixNano()
	s.lastRX.Store(now)
	s.lastTX.Store(now)
	cp := *remote
	if remote.IP != nil {
		cp.IP = append(net.IP(nil), remote.IP...)
	}
	s.remote.Store(&cp)
	return s
}

func (s *Session) startLoops() {
	if s.isClient {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.clientReadLoop()
		}()
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.keepAliveLoop()
	}()
}

// ID returns the 64-bit authenticated session identifier.
func (s *Session) ID() uint64 { return s.id }

// LocalAddr returns the local UDP address.
func (s *Session) LocalAddr() net.Addr { return s.raw.LocalAddr() }

// RemoteAddr returns the peer's current UDP address.
func (s *Session) RemoteAddr() net.Addr {
	if a, ok := s.remote.Load().(*net.UDPAddr); ok && a != nil {
		cp := *a
		if a.IP != nil {
			cp.IP = append(net.IP(nil), a.IP...)
		}
		return &cp
	}
	return &net.UDPAddr{}
}

// QueueDrops returns how many incoming frames were dropped due to a full RX queue.
func (s *Session) QueueDrops() uint64 { return s.drops.Load() }

// QueueSent returns how many encrypted frames have been transmitted.
func (s *Session) QueueSent() uint64 { return s.sent.Load() }

// Closed returns a channel closed when the session terminates.
func (s *Session) Closed() <-chan struct{} { return s.done }

func (s *Session) setRemoteAddr(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	cur, _ := s.remote.Load().(*net.UDPAddr)
	if cur != nil && cur.Port == addr.Port && cur.Zone == addr.Zone && cur.IP.Equal(addr.IP) {
		return
	}
	cp := *addr
	if addr.IP != nil {
		cp.IP = append(net.IP(nil), addr.IP...)
	}
	s.remote.Store(&cp)
}

func (s *Session) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Session) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.rDead.Store(0)
	} else {
		s.rDead.Store(t.UnixNano())
	}
	s.rxMu.Lock()
	close(s.deadCh)
	s.deadCh = make(chan struct{})
	s.rxMu.Unlock()
	return nil
}

func (s *Session) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		s.wDead.Store(0)
	} else {
		s.wDead.Store(t.UnixNano())
	}
	return nil
}

func (s *Session) sendControl(flags byte, frameType byte) error {
	return s.sendFrame(flags, frameType, nil, false)
}

func (s *Session) sendFrame(flags byte, frameType byte, payload []byte, addPad bool) error {
	select {
	case <-s.done:
		return ErrClosed
	default:
	}
	padLen := 0
	if addPad && s.opts.Padding > 0 {
		maxAllowed := maxPacketBytes - (baseHeaderLen + dataOptLen + envelopeLen + gcmTagLen + frameHdrLen + len(payload))
		if maxAllowed > 0 {
			limit := min(s.opts.Padding, maxAllowed)
			var b [1]byte
			_, _ = rand.Read(b[:])
			padLen = int(b[0]) % (limit + 1)
		}
	}
	if baseHeaderLen+dataOptLen+envelopeLen+frameHdrLen+len(payload)+padLen+gcmTagLen > maxPacketBytes {
		return io.ErrShortWrite
	}

	s.txMu.Lock()
	defer s.txMu.Unlock()
	select {
	case <-s.done:
		return ErrClosed
	default:
	}
	seq64 := s.txSeq64.Add(1)
	seqDelta := uint32(len(payload))
	if flags&FlagFIN != 0 {
		seqDelta++
	}
	seq32 := s.tcpSeq.Add(seqDelta) - seqDelta
	ack32 := s.tcpAck.Load()
	opt := buildDataOptions(tsMillis(s.opts.Now()), s.peerTS.Load())
	remote, _ := s.remote.Load().(*net.UDPAddr)
	rp := s.remotePort
	if remote != nil && remote.Port > 0 {
		rp = uint16(remote.Port)
	}
	hdr := Header{
		SrcPort: s.localPort,
		DstPort: rp,
		SeqNum:  seq32,
		AckNum:  ack32,
		Flags:   flags,
		Window:  64240,
		Options: opt[:],
	}
	need := baseHeaderLen + dataOptLen + envelopeLen + frameHdrLen + len(payload) + padLen + gcmTagLen
	if cap(s.wbuf) < need {
		s.wbuf = make([]byte, need)
	}
	pkt := s.wbuf[:baseHeaderLen+dataOptLen+envelopeLen]
	hlen, err := EncodeHeader(pkt, hdr)
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint64(pkt[hlen:hlen+8], s.id)
	binary.BigEndian.PutUint64(pkt[hlen+8:hlen+16], seq64)

	ptLen := frameHdrLen + len(payload) + padLen
	if cap(s.ptBuf) < ptLen {
		s.ptBuf = make([]byte, ptLen)
	}
	pt := s.ptBuf[:ptLen]
	pt[0] = frameType
	pt[1] = byte(padLen)
	copy(pt[frameHdrLen:], payload)
	if padLen > 0 {
		_, _ = rand.Read(pt[frameHdrLen+len(payload):])
	}

	nonce := buildNonce(seq64, s.isClient)
	var aadBuf [96]byte
	aad := makeAAD(aadBuf[:0], pkt, hlen, s.id, seq64)
	pkt = s.tx.Seal(pkt[:hlen+envelopeLen], nonce[:], pt, aad)
	finalizePacket(pkt)

	var n int
	if s.isClient {
		n, err = s.raw.Write(pkt)
	} else {
		n, err = s.raw.WriteToUDP(pkt, remote)
	}
	if err != nil {
		return err
	}
	s.lastTX.Store(s.opts.Now().UnixNano())
	s.sent.Add(1)
	_ = n
	return nil
}

// WriteTo encrypts and sends p as a PSH+ACK Fake TCP frame.
func (s *Session) WriteTo(p []byte, _ net.Addr) (int, error) {
	if err := s.sendFrame(FlagPSH|FlagACK, frameData, p, true); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadFrom returns the next authenticated data payload received on this session.
func (s *Session) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case pkt := <-s.rxCh:
			n := copy(p, pkt.data)
			if pkt.buf != nil {
				rxBufPool.Put(pkt.buf)
			}
			return n, pkt.addr, nil
		default:
		}
		select {
		case <-s.done:
			return 0, nil, ErrClosed
		default:
		}
		s.rxMu.Lock()
		deadCh := s.deadCh
		s.rxMu.Unlock()

		dead := s.rDead.Load()
		var timer *time.Timer
		var timeoutCh <-chan time.Time
		if dead > 0 {
			rem := time.Until(time.Unix(0, dead))
			if rem <= 0 {
				return 0, nil, osTimeoutErr{}
			}
			timer = time.NewTimer(rem)
			timeoutCh = timer.C
		}
		select {
		case pkt := <-s.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			if pkt.buf != nil {
				rxBufPool.Put(pkt.buf)
			}
			return n, pkt.addr, nil
		case <-s.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, ErrClosed
		case <-deadCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timeoutCh:
			return 0, nil, osTimeoutErr{}
		}
	}
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

// Write writes a single framed message to the connected peer.
func (s *Session) Write(p []byte) (int, error) { return s.WriteTo(p, s.RemoteAddr()) }

// Read reads a single framed message from the connected peer.
func (s *Session) Read(p []byte) (int, error) {
	n, _, err := s.ReadFrom(p)
	return n, err
}

func (s *Session) handlePacket(hdr Header, body []byte, from *net.UDPAddr, rw *replayWindow) (frameType byte, ok bool) {
	if len(body) < envelopeLen+gcmTagLen+frameHdrLen || len(body) > maxPacketBytes {
		return 0, false
	}
	sessID := binary.BigEndian.Uint64(body[:8])
	if sessID != s.id {
		return 0, false
	}
	seq64 := binary.BigEndian.Uint64(body[8:16])
	hlen := int(hdr.DataOff) * 4
	if hlen < baseHeaderLen || hlen > maxHeaderLen {
		return 0, false
	}
	var rawHdrArr [maxHeaderLen]byte
	rawHdr := rawHdrArr[:hlen]
	_, err := EncodeHeader(rawHdr, hdr)
	if err != nil {
		return 0, false
	}
	// Authenticate before updating replay window so forged sequence numbers cannot poison it.
	nonce := buildNonce(seq64, !s.isClient)
	var aadBuf [96]byte
	aad := makeAAD(aadBuf[:0], rawHdr, hlen, sessID, seq64)
	bp := rxBufPool.Get().(*[]byte)
	pt, err := s.rx.Open((*bp)[:0], nonce[:], body[envelopeLen:], aad)
	if err != nil || len(pt) < frameHdrLen {
		rxBufPool.Put(bp)
		return 0, false
	}
	if !rw.accept(seq64) {
		rxBufPool.Put(bp)
		return 0, false
	}
	ft := pt[0]
	padLen := int(pt[1])
	if frameHdrLen+padLen > len(pt) {
		rxBufPool.Put(bp)
		return 0, false
	}
	payload := pt[frameHdrLen : len(pt)-padLen]
	s.lastRX.Store(s.opts.Now().UnixNano())
	if ts := headerTSVal(hdr.Options); ts != 0 {
		s.peerTS.Store(ts)
	}
	if len(payload) > 0 {
		advance := hdr.SeqNum + uint32(len(payload))
		s.tcpAck.Store(advance)
	}
	if from != nil {
		s.setRemoteAddr(from)
	}
	switch ft {
	case frameFIN, frameRST:
		rxBufPool.Put(bp)
		go s.closeWithoutSend()
		return ft, true
	case frameHandshakeACK:
		rxBufPool.Put(bp)
		if !s.isClient {
			_ = s.sendControl(FlagACK, frameEstablished)
		}
		return ft, true
	case frameKeepAlive, frameEstablished:
		rxBufPool.Put(bp)
		return ft, true
	case frameData:
		if len(payload) == 0 {
			rxBufPool.Put(bp)
			return ft, true
		}
		select {
		case <-s.done:
			rxBufPool.Put(bp)
			return ft, true
		default:
		}
		// s.remote stores an immutable *net.UDPAddr snapshot copied on update.
		var addr net.Addr
		if a, _ := s.remote.Load().(*net.UDPAddr); a != nil {
			addr = a
		} else {
			addr = &net.UDPAddr{}
		}
		select {
		case s.rxCh <- rxPacket{buf: bp, data: payload, addr: addr}:
		default:
			rxBufPool.Put(bp)
			s.drops.Add(1)
		}
		return ft, true
	default:
		rxBufPool.Put(bp)
		return 0, false
	}
}

func (s *Session) clientReadLoop() {
	rw := &replayWindow{}
	buf := make([]byte, maxPacketBytes)
	for {
		select {
		case <-s.done:
			return
		default:
		}
		n, err := s.raw.Read(buf)
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			s.closeWithoutSend()
			return
		}
		hdr, body, err := ParseHeader(buf[:n])
		if err != nil {
			continue
		}
		s.handlePacket(hdr, body, nil, rw)
	}
}

func (s *Session) keepAliveLoop() {
	interval := s.opts.KeepAliveInterval
	idleTimeout := s.opts.IdleTimeout
	// Sleep until the earliest of the next keepalive or idle-timeout deadline
	// instead of polling every 2s on idle sessions.
	nextWait := func(now time.Time) time.Duration {
		rxRem := idleTimeout - now.Sub(time.Unix(0, s.lastRX.Load()))
		txRem := interval - now.Sub(time.Unix(0, s.lastTX.Load()))
		w := min(rxRem, txRem)
		if w < 50*time.Millisecond {
			w = 50 * time.Millisecond
		}
		if w > interval {
			w = interval
		}
		return w
	}
	t := time.NewTimer(nextWait(s.opts.Now()))
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			now := s.opts.Now()
			if now.Sub(time.Unix(0, s.lastRX.Load())) >= idleTimeout {
				s.closeWithoutSend()
				return
			}
			if now.Sub(time.Unix(0, s.lastTX.Load())) >= interval {
				_ = s.sendControl(FlagACK, frameKeepAlive)
				now = s.opts.Now()
			}
			t.Reset(nextWait(now))
		}
	}
}

func (s *Session) drainRX() {
	for {
		select {
		case pkt := <-s.rxCh:
			if pkt.buf != nil {
				rxBufPool.Put(pkt.buf)
			}
		default:
			return
		}
	}
}

func (s *Session) closeWithoutSend() {
	s.closeOnce.Do(func() {
		close(s.done)
		// Leave already-queued RX packets intact so ReadFrom can drain data
		// that arrived ahead of a peer FIN.
		if s.isClient {
			_ = s.raw.Close()
		} else if s.parent != nil {
			s.parent.removeSession(s.id)
		}
	})
}

// Close sends a best-effort authenticated FIN+ACK and releases all session resources.
func (s *Session) Close() error {
	var sendErr error
	s.closeOnce.Do(func() {
		sendErr = s.sendControlUnchecked(FlagFIN|FlagACK, frameFIN)
		close(s.done)
		s.drainRX()
		if s.isClient {
			_ = s.raw.Close()
		} else if s.parent != nil {
			s.parent.removeSession(s.id)
		}
	})
	s.wg.Wait()
	_ = sendErr
	return nil
}

// Reset sends an authenticated RST+ACK and immediately tears down the session.
func (s *Session) Reset() error {
	s.closeOnce.Do(func() {
		_ = s.sendControlUnchecked(FlagRST|FlagACK, frameRST)
		close(s.done)
		s.drainRX()
		if s.isClient {
			_ = s.raw.Close()
		} else if s.parent != nil {
			s.parent.removeSession(s.id)
		}
	})
	s.wg.Wait()
	return nil
}

func (s *Session) sendControlUnchecked(flags byte, frameType byte) error {
	s.txMu.Lock()
	defer s.txMu.Unlock()
	seq64 := s.txSeq64.Add(1)
	seq32 := s.tcpSeq.Add(1) - 1
	ack32 := s.tcpAck.Load()
	opt := buildDataOptions(tsMillis(s.opts.Now()), s.peerTS.Load())
	remote, _ := s.remote.Load().(*net.UDPAddr)
	if remote == nil {
		return ErrClosed
	}
	rp := s.remotePort
	if remote.Port > 0 {
		rp = uint16(remote.Port)
	}
	hdr := Header{
		SrcPort: s.localPort,
		DstPort: rp,
		SeqNum:  seq32,
		AckNum:  ack32,
		Flags:   flags,
		Window:  64240,
		Options: opt[:],
	}
	var pktArr [128]byte
	pkt := pktArr[:baseHeaderLen+dataOptLen+envelopeLen]
	hlen, err := EncodeHeader(pkt, hdr)
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint64(pkt[hlen:hlen+8], s.id)
	binary.BigEndian.PutUint64(pkt[hlen+8:hlen+16], seq64)
	pt := [frameHdrLen]byte{frameType, 0}
	nonce := buildNonce(seq64, s.isClient)
	var aadBuf [96]byte
	aad := makeAAD(aadBuf[:0], pkt, hlen, s.id, seq64)
	pkt = s.tx.Seal(pkt, nonce[:], pt[:], aad)
	finalizePacket(pkt)
	if s.isClient {
		_ = s.raw.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, err = s.raw.Write(pkt)
	} else {
		_, err = s.raw.WriteToUDP(pkt, remote)
	}
	return err
}

// halfOpenState holds one pending SYN/SYN-ACK handshake on the listener.
type halfOpenState struct {
	id      uint64
	cNonce  [16]byte
	sNonce  [16]byte
	cISN    uint32
	sISN    uint32
	tx, rx  cipher.AEAD
	remote  *net.UDPAddr
	created time.Time
}

type serverSession struct {
	s  *Session
	rw *replayWindow
}

// Listener accepts authenticated Fake TCP sessions over one standard UDP socket.
type Listener struct {
	conn    *net.UDPConn
	authKey [32]byte
	opts    Options

	mu       sync.Mutex
	halfOpen map[uint64]*halfOpenState
	byCNonce map[[16]byte]uint64
	synSeen  map[[16]byte]time.Time
	sessions map[uint64]*serverSession
	closed   bool

	acceptCh  chan *Session
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// Listen binds a UDP socket on addr (IPv4 or IPv6) and serves authenticated Fake TCP handshakes.
func Listen(addr, token string, opts *Options) (*Listener, error) {
	if len(token) < 16 {
		return nil, errors.New("faketcp: token too short")
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uc, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		return nil, err
	}
	o := opts.withDefaults()
	if o.ReadBuffer > 0 {
		_ = uc.SetReadBuffer(o.ReadBuffer)
	}
	if o.WriteBuffer > 0 {
		_ = uc.SetWriteBuffer(o.WriteBuffer)
	}
	l := &Listener{
		conn:     uc,
		authKey:  deriveAuthKey(token),
		opts:     o,
		halfOpen: make(map[uint64]*halfOpenState),
		byCNonce: make(map[[16]byte]uint64),
		synSeen:  make(map[[16]byte]time.Time),
		sessions: make(map[uint64]*serverSession),
		acceptCh: make(chan *Session, acceptQueueCap),
		done:     make(chan struct{}),
	}
	l.wg.Add(2)
	go func() { defer l.wg.Done(); l.readLoop() }()
	go func() { defer l.wg.Done(); l.sweepLoop() }()
	return l, nil
}

// Addr returns the listener's bound UDP address.
func (l *Listener) Addr() net.Addr { return l.conn.LocalAddr() }

// SessionCount returns the number of active established sessions.
func (l *Listener) SessionCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sessions)
}

// Accept waits for and returns the next authenticated Fake TCP session.
func (l *Listener) Accept() (*Session, error) {
	select {
	case s := <-l.acceptCh:
		return s, nil
	case <-l.done:
		return nil, ErrClosed
	}
}

// Close shuts down the listener, tears down all active sessions, and waits for
// all listener goroutines to exit.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
		_ = l.conn.Close()
		l.mu.Lock()
		l.closed = true
		active := make([]*Session, 0, len(l.sessions))
		for _, ss := range l.sessions {
			active = append(active, ss.s)
		}
		l.sessions = make(map[uint64]*serverSession)
		l.halfOpen = make(map[uint64]*halfOpenState)
		l.byCNonce = make(map[[16]byte]uint64)
		l.mu.Unlock()
		for _, s := range active {
			s.closeWithoutSend()
			s.wg.Wait()
		}
		for {
			select {
			case s := <-l.acceptCh:
				s.closeWithoutSend()
				s.wg.Wait()
			default:
				goto drained
			}
		}
	drained:
	})
	l.wg.Wait()
	return nil
}

func (l *Listener) removeSession(id uint64) {
	l.mu.Lock()
	delete(l.sessions, id)
	l.mu.Unlock()
}

func (l *Listener) sweepLoop() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.done:
			return
		case now := <-t.C:
			l.mu.Lock()
			for id, ho := range l.halfOpen {
				if now.Sub(ho.created) > halfOpenTTL {
					delete(l.halfOpen, id)
					delete(l.byCNonce, ho.cNonce)
				}
			}
			for n, seenAt := range l.synSeen {
				if now.Sub(seenAt) > maxClockSkewSec*time.Second {
					delete(l.synSeen, n)
				}
			}
			l.mu.Unlock()
		}
	}
}

func (l *Listener) readLoop() {
	buf := make([]byte, maxPacketBytes)
	errBackoff := 10 * time.Millisecond
	for {
		n, from, err := l.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			t := time.NewTimer(errBackoff)
			select {
			case <-l.done:
				t.Stop()
				return
			case <-t.C:
			}
			errBackoff = min(errBackoff*2, 250*time.Millisecond)
			continue
		}
		errBackoff = 10 * time.Millisecond
		hdr, body, err := ParseHeader(buf[:n])
		if err != nil {
			continue
		}
		if hdr.Flags == FlagSYN {
			l.handleSYN(hdr, body, from)
			continue
		}
		if len(body) < envelopeLen+gcmTagLen+frameHdrLen {
			continue
		}
		sessID := binary.BigEndian.Uint64(body[:8])
		l.mu.Lock()
		ss := l.sessions[sessID]
		ho := l.halfOpen[sessID]
		l.mu.Unlock()
		if ss != nil {
			ss.s.handlePacket(hdr, body, from, ss.rw)
			continue
		}
		if ho != nil {
			l.handleHalfOpenACK(ho, hdr, body, from)
		}
	}
}

func (l *Listener) handleSYN(hdr Header, body []byte, from *net.UDPAddr) {
	if len(body) != synPayloadLen {
		return
	}
	if string(body[0:4]) != wireMagic || body[4] != wireVersion {
		return
	}
	now := l.opts.Now()
	ts := int64(binary.BigEndian.Uint64(body[5:13]))
	if diff := now.Unix() - ts; diff > maxClockSkewSec || diff < -maxClockSkewSec {
		return
	}
	wantMAC := macTag(l.authKey, "syn", body[:len(body)-16])
	if subtle.ConstantTimeCompare(body[len(body)-16:], wantMAC) != 1 {
		return
	}
	var cNonce [16]byte
	copy(cNonce[:], body[13:29])
	cISN := binary.BigEndian.Uint32(body[29:33])
	if hdr.SeqNum != cISN {
		return
	}

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	if id, ok := l.byCNonce[cNonce]; ok {
		if ho := l.halfOpen[id]; ho != nil {
			l.mu.Unlock()
			l.sendSynAck(ho, from, headerTSVal(hdr.Options))
			return
		}
		// Already completed or evicted — silently ignore replayed SYN.
		l.mu.Unlock()
		return
	}
	if _, seen := l.synSeen[cNonce]; seen {
		l.mu.Unlock()
		return
	}
	if len(l.halfOpen) >= maxHalfOpen || len(l.sessions) >= l.opts.MaxSessions {
		l.mu.Unlock()
		return
	}
	if len(l.synSeen) >= synReplayCap {
		// Evict oldest-style entries when full to bound memory.
		for k, at := range l.synSeen {
			if now.Sub(at) > maxClockSkewSec*time.Second || len(l.synSeen) >= synReplayCap {
				delete(l.synSeen, k)
				if len(l.synSeen) < synReplayCap/2 {
					break
				}
			}
		}
	}
	var sNonce [16]byte
	if _, err := rand.Read(sNonce[:]); err != nil {
		l.mu.Unlock()
		return
	}
	sessID := randUint64()
	for l.halfOpen[sessID] != nil || l.sessions[sessID] != nil {
		sessID = randUint64()
	}
	sISN := randUint32()
	tx, rx, err := deriveSessionAEAD(l.authKey, cNonce[:], sNonce[:], sessID, false)
	if err != nil {
		l.mu.Unlock()
		return
	}
	cpAddr := *from
	if from.IP != nil {
		cpAddr.IP = append(net.IP(nil), from.IP...)
	}
	ho := &halfOpenState{
		id:      sessID,
		cNonce:  cNonce,
		sNonce:  sNonce,
		cISN:    cISN,
		sISN:    sISN,
		tx:      tx,
		rx:      rx,
		remote:  &cpAddr,
		created: now,
	}
	l.halfOpen[sessID] = ho
	l.byCNonce[cNonce] = sessID
	l.synSeen[cNonce] = now
	l.mu.Unlock()

	l.sendSynAck(ho, from, headerTSVal(hdr.Options))
}

func (l *Listener) sendSynAck(ho *halfOpenState, to *net.UDPAddr, peerTS uint32) {
	opt := buildSynOptions(tsMillis(l.opts.Now()), peerTS)
	lp := udpPortOf(l.conn.LocalAddr())
	if lp == 0 {
		lp = 443
	}
	rp := udpPortOf(to)
	hdr := Header{
		SrcPort: lp,
		DstPort: rp,
		SeqNum:  ho.sISN,
		AckNum:  ho.cISN + 1,
		Flags:   FlagSYN | FlagACK,
		Window:  64240,
		Options: opt[:],
	}
	var pktArr [128]byte
	pkt := pktArr[:baseHeaderLen+synOptLen+synAckPayloadLen]
	hlen, err := EncodeHeader(pkt, hdr)
	if err != nil {
		return
	}
	p := pkt[hlen:]
	binary.BigEndian.PutUint64(p[0:8], ho.id)
	copy(p[8:24], ho.sNonce[:])
	var cISNBuf, sISNBuf [4]byte
	binary.BigEndian.PutUint32(cISNBuf[:], ho.cISN)
	binary.BigEndian.PutUint32(sISNBuf[:], ho.sISN)
	tag := macTag(l.authKey, "synack", ho.cNonce[:], ho.sNonce[:], p[0:8], cISNBuf[:], sISNBuf[:])
	copy(p[24:40], tag)
	finalizePacket(pkt)
	_, _ = l.conn.WriteToUDP(pkt, to)
}

func (l *Listener) handleHalfOpenACK(ho *halfOpenState, hdr Header, body []byte, from *net.UDPAddr) {
	if hdr.Flags&FlagACK == 0 || hdr.Flags&FlagSYN != 0 {
		return
	}
	seq64 := binary.BigEndian.Uint64(body[8:16])
	hlen := int(hdr.DataOff) * 4
	if hlen < baseHeaderLen || hlen > maxHeaderLen || len(body) > maxPacketBytes {
		return
	}
	var rawHdrArr [maxHeaderLen]byte
	rawHdr := rawHdrArr[:hlen]
	if _, err := EncodeHeader(rawHdr, hdr); err != nil {
		return
	}
	nonce := buildNonce(seq64, true)
	var aadBuf [96]byte
	aad := makeAAD(aadBuf[:0], rawHdr, hlen, ho.id, seq64)
	ct := body[envelopeLen:]
	var ptArr [128]byte
	var pt []byte
	var err error
	if len(ct) <= len(ptArr) {
		pt, err = ho.rx.Open(ptArr[:0], nonce[:], ct, aad)
	} else {
		bp := rxBufPool.Get().(*[]byte)
		defer rxBufPool.Put(bp)
		pt, err = ho.rx.Open((*bp)[:0], nonce[:], ct, aad)
	}
	if err != nil || len(pt) < frameHdrLen || pt[0] != frameHandshakeACK {
		return
	}
	l.mu.Lock()
	if l.closed || l.halfOpen[ho.id] != ho {
		l.mu.Unlock()
		return
	}
	if len(l.sessions) >= l.opts.MaxSessions {
		delete(l.halfOpen, ho.id)
		delete(l.byCNonce, ho.cNonce)
		l.mu.Unlock()
		return
	}
	delete(l.halfOpen, ho.id)
	delete(l.byCNonce, ho.cNonce)
	rw := &replayWindow{}
	rw.accept(seq64)
	s := newSession(ho.id, false, l, l.conn, from, ho.tx, ho.rx, ho.sISN+1, ho.cISN+1, l.opts)
	if ts := headerTSVal(hdr.Options); ts != 0 {
		s.peerTS.Store(ts)
	}
	l.sessions[ho.id] = &serverSession{s: s, rw: rw}
	l.mu.Unlock()

	if err := s.sendControl(FlagACK, frameEstablished); err != nil {
		s.closeWithoutSend()
		return
	}
	s.startLoops()
	select {
	case l.acceptCh <- s:
	default:
		_ = s.Reset()
	}
}

// DialContext opens a UDP socket to addr, executes the authenticated 3-way Fake TCP
// handshake (SYN -> SYN-ACK -> ACK -> ACK-confirm), and returns the established Session.
func DialContext(ctx context.Context, addr, token string, opts *Options) (*Session, error) {
	if len(token) < 16 {
		return nil, errors.New("faketcp: token too short")
	}
	o := opts.withDefaults()
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uc, err := net.DialUDP("udp", o.LocalAddr, raddr)
	if err != nil {
		return nil, err
	}
	if o.ReadBuffer > 0 {
		_ = uc.SetReadBuffer(o.ReadBuffer)
	}
	if o.WriteBuffer > 0 {
		_ = uc.SetWriteBuffer(o.WriteBuffer)
	}
	dctx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		dctx, cancel = context.WithTimeout(ctx, o.DialTimeout)
		defer cancel()
	}
	stopClose := context.AfterFunc(dctx, func() { _ = uc.Close() })
	defer stopClose()

	authKey := deriveAuthKey(token)
	var cNonce [16]byte
	if _, err := rand.Read(cNonce[:]); err != nil {
		_ = uc.Close()
		return nil, err
	}
	cISN := randUint32()
	lp := udpPortOf(uc.LocalAddr())
	if lp == 0 {
		lp = randPort()
	}
	rp := udpPortOf(raddr)
	if rp == 0 {
		rp = 443
	}

	var synBuf [128]byte
	buildSYN := func() []byte {
		opt := buildSynOptions(tsMillis(o.Now()), 0)
		hdr := Header{
			SrcPort: lp,
			DstPort: rp,
			SeqNum:  cISN,
			AckNum:  0,
			Flags:   FlagSYN,
			Window:  64240,
			Options: opt[:],
		}
		pkt := synBuf[:baseHeaderLen+synOptLen+synPayloadLen]
		hlen, _ := EncodeHeader(pkt, hdr)
		p := pkt[hlen:]
		copy(p[0:4], wireMagic)
		p[4] = wireVersion
		binary.BigEndian.PutUint64(p[5:13], uint64(o.Now().Unix()))
		copy(p[13:29], cNonce[:])
		binary.BigEndian.PutUint32(p[29:33], cISN)
		copy(p[33:49], macTag(authKey, "syn", p[0:33]))
		finalizePacket(pkt)
		return pkt
	}

	synPkt := buildSYN()
	buf := make([]byte, maxPacketBytes)

	var (
		sessID uint64
		sNonce [16]byte
		sISN   uint32
		peerTS uint32
		tx, rx cipher.AEAD
	)

	// Step 1: SYN -> SYN-ACK
	for {
		if err := dctx.Err(); err != nil {
			_ = uc.Close()
			return nil, fmt.Errorf("%w: awaiting SYN-ACK (%v)", ErrTimeout, err)
		}
		if _, err := uc.Write(synPkt); err != nil {
			_ = uc.Close()
			if dctx.Err() != nil {
				return nil, fmt.Errorf("%w: awaiting SYN-ACK", ErrTimeout)
			}
			return nil, err
		}
		_ = uc.SetReadDeadline(time.Now().Add(o.RetryInterval))
		n, err := uc.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = uc.Close()
			if dctx.Err() != nil {
				return nil, fmt.Errorf("%w: awaiting SYN-ACK", ErrTimeout)
			}
			return nil, err
		}
		hdr, body, err := ParseHeader(buf[:n])
		if err != nil || hdr.Flags != (FlagSYN|FlagACK) || len(body) != synAckPayloadLen || hdr.AckNum != cISN+1 {
			continue
		}
		var cISNBuf, sISNBuf [4]byte
		binary.BigEndian.PutUint32(cISNBuf[:], cISN)
		binary.BigEndian.PutUint32(sISNBuf[:], hdr.SeqNum)
		want := macTag(authKey, "synack", cNonce[:], body[8:24], body[0:8], cISNBuf[:], sISNBuf[:])
		if subtle.ConstantTimeCompare(body[24:40], want) != 1 {
			_ = uc.Close()
			return nil, ErrAuth
		}
		sessID = binary.BigEndian.Uint64(body[0:8])
		if sessID == 0 {
			continue
		}
		copy(sNonce[:], body[8:24])
		sISN = hdr.SeqNum
		peerTS = headerTSVal(hdr.Options)
		tx, rx, err = deriveSessionAEAD(authKey, cNonce[:], sNonce[:], sessID, true)
		if err != nil {
			_ = uc.Close()
			return nil, err
		}
		break
	}

	// Step 2: ACK -> server ACK(frameEstablished)
	sess := newSession(sessID, true, nil, uc, raddr, tx, rx, cISN+1, sISN+1, o)
	sess.peerTS.Store(peerTS)
	rw := &replayWindow{}
	for {
		if err := dctx.Err(); err != nil {
			_ = uc.Close()
			return nil, fmt.Errorf("%w: awaiting ACK confirm (%v)", ErrTimeout, err)
		}
		if err := sess.sendControl(FlagACK, frameHandshakeACK); err != nil {
			_ = uc.Close()
			if dctx.Err() != nil {
				return nil, fmt.Errorf("%w: awaiting ACK confirm", ErrTimeout)
			}
			return nil, err
		}
		_ = uc.SetReadDeadline(time.Now().Add(o.RetryInterval))
		n, err := uc.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = uc.Close()
			if dctx.Err() != nil {
				return nil, fmt.Errorf("%w: awaiting ACK confirm", ErrTimeout)
			}
			return nil, err
		}
		hdr, body, err := ParseHeader(buf[:n])
		if err != nil {
			continue
		}
		if ft, ok := sess.handlePacket(hdr, body, nil, rw); ok && ft == frameEstablished {
			break
		}
	}
	_ = uc.SetReadDeadline(time.Time{})
	stopClose()
	sess.startLoops()
	return sess, nil
}

// KCPConv derives the deterministic 32-bit KCP conversation ID shared by both
// ends of an authenticated Fake TCP session.
func KCPConv(sessID uint64) uint32 {
	v := uint32(sessID ^ (sessID >> 32))
	if v == 0 {
		v = 1
	}
	return v
}

// StreamConfig configures reliable KCP stream framing over a Fake TCP Session.
type StreamConfig struct {
	MTU      int
	Window   int
	Interval int
}

func (sc StreamConfig) withDefaults() StreamConfig {
	if sc.MTU <= 0 {
		sc.MTU = DefaultMTU
	}
	if sc.Window <= 0 {
		sc.Window = 2048
	}
	if sc.Interval <= 0 {
		sc.Interval = 10
	}
	return sc
}

func tuneStream(s *kcp.UDPSession, sc StreamConfig) {
	sc = sc.withDefaults()
	s.SetNoDelay(1, sc.Interval, 2, 1)
	s.SetWindowSize(sc.Window, sc.Window)
	s.SetMtu(sc.MTU)
	s.SetStreamMode(true)
	s.SetWriteDelay(false)
	s.SetACKNoDelay(true)
}

// WrapStream turns an authenticated Session into a reliable ordered net.Conn
// backed by KCP (with no extra crypto since Session already seals with AES-256-GCM).
func WrapStream(sess *Session, sc StreamConfig) (*kcp.UDPSession, error) {
	raddr, _ := sess.RemoteAddr().(*net.UDPAddr)
	if raddr == nil {
		raddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	}
	ks, err := kcp.NewConn4(KCPConv(sess.ID()), raddr, nil, 0, 0, true, sess)
	if err != nil {
		return nil, err
	}
	tuneStream(ks, sc)
	return ks, nil
}

const (
	kcpIdleInterval    = 500
	kcpIdleSwitchAfter = 1 * time.Second
	smuxHeaderSize     = 8
)

// DialStream dials a Fake TCP session and returns a reliable ordered stream net.Conn.
func DialStream(ctx context.Context, addr, token string, opts *Options, sc StreamConfig) (net.Conn, error) {
	sc = sc.withDefaults()
	sess, err := DialContext(ctx, addr, token, opts)
	if err != nil {
		return nil, err
	}
	ks, err := WrapStream(sess, sc)
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	return newStreamConn(ks, sess, sc.Interval), nil
}

type streamConn struct {
	*kcp.UDPSession
	sess         *Session
	fastInterval int
	once         sync.Once

	mu       sync.Mutex
	timer    *time.Timer
	closed   bool
	slow     atomic.Bool
	lastData atomic.Int64
}

func newStreamConn(ks *kcp.UDPSession, sess *Session, fastInterval int) *streamConn {
	if fastInterval <= 0 {
		fastInterval = 10
	}
	c := &streamConn{UDPSession: ks, sess: sess, fastInterval: fastInterval}
	c.lastData.Store(time.Now().UnixNano())
	c.timer = time.AfterFunc(kcpIdleSwitchAfter, c.maybeIdle)
	return c
}

func (c *streamConn) maybeIdle() {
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

func (c *streamConn) wakeFast() {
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

func (c *streamConn) touch() {
	c.lastData.Store(time.Now().UnixNano())
	if c.slow.Load() {
		c.wakeFast()
	}
}

func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.UDPSession.Read(p)
	// Ignore 8-byte smux NOP keepalive headers so idle sessions remain at 2 Hz.
	if n > smuxHeaderSize {
		c.touch()
	}
	return n, err
}

func (c *streamConn) Write(p []byte) (int, error) {
	if len(p) > smuxHeaderSize {
		c.touch()
	}
	return c.UDPSession.Write(p)
}

func (c *streamConn) Close() error {
	var err error
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		if c.timer != nil {
			c.timer.Stop()
			c.timer = nil
		}
		c.mu.Unlock()
		err = c.UDPSession.Close()
		_ = c.sess.Close()
	})
	return err
}

func (c *streamConn) UnderlyingSession() *Session { return c.sess }

// StreamListener wraps a Listener so Accept returns reliable ordered net.Conn streams.
type StreamListener struct {
	l  *Listener
	sc StreamConfig
}

// ListenStream listens on addr (IPv4 or IPv6) and accepts reliable Fake TCP streams.
func ListenStream(addr, token string, opts *Options, sc StreamConfig) (*StreamListener, error) {
	l, err := Listen(addr, token, opts)
	if err != nil {
		return nil, err
	}
	return &StreamListener{l: l, sc: sc.withDefaults()}, nil
}

// Addr returns the listener address.
func (sl *StreamListener) Addr() net.Addr { return sl.l.Addr() }

// SessionCount returns active established sessions.
func (sl *StreamListener) SessionCount() int { return sl.l.SessionCount() }

// Accept waits for the next authenticated Fake TCP session and wraps it as a reliable stream.
func (sl *StreamListener) Accept() (net.Conn, error) {
	sess, err := sl.l.Accept()
	if err != nil {
		return nil, err
	}
	ks, err := WrapStream(sess, sl.sc)
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	return newStreamConn(ks, sess, sl.sc.Interval), nil
}

// Close closes the underlying Listener and all active sessions.
func (sl *StreamListener) Close() error { return sl.l.Close() }

// JoinAddr formats host and port safely for IPv4 and IPv6.
func JoinAddr(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
