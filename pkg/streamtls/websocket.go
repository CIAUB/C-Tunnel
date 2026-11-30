package streamtls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"net"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	wsDomain      = "c-tunnel/websocket/v1/"
	wsEphemeral   = 32
	wsMaxResponse = 8 << 10
)

type webSocketResponseHeader [wsEphemeral + chacha20poly1305.NonceSizeX + 2]byte

func (h *webSocketResponseHeader) publicKey() []byte { return h[:wsEphemeral] }
func (h *webSocketResponseHeader) nonce() []byte {
	return h[wsEphemeral : wsEphemeral+chacha20poly1305.NonceSizeX]
}
func (h *webSocketResponseHeader) maskedLength() []byte { return h[len(h)-2:] }

// WrapWebSocket authenticates and encrypts a WebSocket byte stream. The
// endpoints exchange X25519 public keys. The dialer verifies the pinned server
// signature before sending an encrypted token proof. The returned stream
// supports half-close.
func WrapWebSocket(ctx context.Context, raw net.Conn, config *tls.Config, server bool, token, protocol string, opts Options) (conn net.Conn, err error) {
	defer func() {
		if err != nil {
			_ = raw.Close()
		}
	}()
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if config == nil || (!server && config.VerifyConnection == nil) {
		return nil, errors.New("protected WebSocket requires a server identity and pin verifier")
	}
	if len(token) < 16 || protocol == "" {
		return nil, errors.New("protected WebSocket requires a tunnel token and protocol")
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if opts.Jitter > 0 {
		timer := time.NewTimer(randv2.N(opts.Jitter + 1))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	session, err := handshakeWebSocket(raw, config, server, token, protocol)
	stop()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("protected WebSocket handshake: %w", err)
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return &protectedWebSocket{
		stream:    &stream{Conn: session.records, raw: raw, padding: opts.Padding},
		exportKey: session.exportKey,
	}, nil
}

type webSocketSession struct {
	records   *webSocketRecords
	exportKey [sha256.Size]byte
}

func handshakeWebSocket(raw net.Conn, config *tls.Config, server bool, token, protocol string) (webSocketSession, error) {
	wire := fullWriteConn{Conn: raw}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return webSocketSession{}, err
	}
	if !server {
		public := priv.PublicKey().Bytes()
		if _, err := wire.Write(public); err != nil {
			return webSocketSession{}, err
		}
		return finishWebSocketClient(wire, config, priv, token, webSocketClientHash(protocol, public))
	}
	var public [wsEphemeral]byte
	if _, err := io.ReadFull(wire, public[:]); err != nil {
		return webSocketSession{}, err
	}
	return finishWebSocketServer(wire, config, priv, token, webSocketClientHash(protocol, public[:]), public[:])
}

func webSocketClientHash(protocol string, public []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(wsDomain + "client ephemeral/" + protocol))
	h.Write(public)
	var digest [sha256.Size]byte
	h.Sum(digest[:0])
	return digest
}

func finishWebSocketServer(wire net.Conn, config *tls.Config, priv *ecdh.PrivateKey, token string, clientHash [sha256.Size]byte, clientPublic []byte) (webSocketSession, error) {
	if len(config.Certificates) == 0 || len(config.Certificates[0].Certificate) == 0 {
		return webSocketSession{}, errors.New("missing WebSocket signing certificate")
	}
	identity := config.Certificates[0]
	signer, ok := identity.PrivateKey.(crypto.Signer)
	if !ok {
		return webSocketSession{}, errors.New("WebSocket identity cannot sign")
	}
	shared, err := webSocketSharedKey(priv, clientPublic)
	if err != nil {
		return webSocketSession{}, err
	}
	defer clear(shared)
	aead, maskKey, err := webSocketResponseKeys(shared, clientHash)
	if err != nil {
		return webSocketSession{}, err
	}
	defer clear(maskKey)
	cert := identity.Certificate[0]
	if len(cert) > wsMaxResponse {
		return webSocketSession{}, errors.New("WebSocket signing certificate is too large")
	}
	var header webSocketResponseHeader
	copy(header.publicKey(), priv.PublicKey().Bytes())
	if _, err := rand.Read(header.nonce()); err != nil {
		return webSocketSession{}, err
	}
	transcript := webSocketSignatureInput(clientHash, header.nonce(), header.publicKey(), cert)
	algorithm, opts, err := webSocketSignatureAlgorithm(signer.Public())
	if err != nil {
		return webSocketSession{}, err
	}
	signatureInput := transcript[:]
	if algorithm != x509.PureEd25519 {
		digest := sha256.Sum256(signatureInput)
		signatureInput = digest[:]
	}
	signature, err := signer.Sign(rand.Reader, signatureInput, opts)
	if err != nil {
		return webSocketSession{}, err
	}
	plaintext := binary.BigEndian.AppendUint16(nil, uint16(len(cert)))
	plaintext = append(plaintext, cert...)
	plaintext = append(plaintext, signature...)
	responseSize := len(plaintext) + aead.Overhead()
	if responseSize > wsMaxResponse {
		return webSocketSession{}, errors.New("WebSocket identity envelope is too large")
	}
	mask := webSocketResponseLengthMask(maskKey, clientHash, header.nonce())
	binary.BigEndian.PutUint16(header.maskedLength(), uint16(responseSize)^mask)
	aad := webSocketResponseAAD(clientHash, header.maskedLength())
	response := aead.Seal(header[:], header.nonce(), plaintext, aad[:])
	if _, err := wire.Write(response); err != nil {
		return webSocketSession{}, err
	}
	session, finished, err := webSocketTraffic(wire, shared, token, clientHash, response, true)
	if err != nil {
		return webSocketSession{}, err
	}
	if err := readWebSocketFinished(wire, finished.recv); err != nil {
		return webSocketSession{}, err
	}
	if err := writeWebSocketFinished(wire, finished.send); err != nil {
		return webSocketSession{}, err
	}
	return session, nil
}

func finishWebSocketClient(wire net.Conn, config *tls.Config, priv *ecdh.PrivateKey, token string, clientHash [sha256.Size]byte) (webSocketSession, error) {
	var header webSocketResponseHeader
	if _, err := io.ReadFull(wire, header[:]); err != nil {
		return webSocketSession{}, err
	}
	shared, err := webSocketSharedKey(priv, header.publicKey())
	if err != nil {
		return webSocketSession{}, err
	}
	defer clear(shared)
	aead, maskKey, err := webSocketResponseKeys(shared, clientHash)
	if err != nil {
		return webSocketSession{}, err
	}
	defer clear(maskKey)
	mask := webSocketResponseLengthMask(maskKey, clientHash, header.nonce())
	size := int(binary.BigEndian.Uint16(header.maskedLength()) ^ mask)
	if size <= 2+aead.Overhead() || size > wsMaxResponse {
		return webSocketSession{}, errors.New("invalid WebSocket identity envelope length")
	}
	response := make([]byte, len(header)+size)
	copy(response, header[:])
	if _, err := io.ReadFull(wire, response[len(header):]); err != nil {
		return webSocketSession{}, err
	}
	aad := webSocketResponseAAD(clientHash, header.maskedLength())
	data, err := aead.Open(nil, header.nonce(), response[len(header):], aad[:])
	if err != nil {
		return webSocketSession{}, err
	}
	certLen := int(binary.BigEndian.Uint16(data))
	data = data[2:]
	if certLen == 0 || certLen >= len(data) {
		return webSocketSession{}, errors.New("invalid WebSocket signing certificate length")
	}
	cert, err := x509.ParseCertificate(data[:certLen])
	if err != nil {
		return webSocketSession{}, err
	}
	if err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		return webSocketSession{}, err
	}
	transcript := webSocketSignatureInput(clientHash, header.nonce(), header.publicKey(), data[:certLen])
	algorithm, _, err := webSocketSignatureAlgorithm(cert.PublicKey)
	if err != nil {
		return webSocketSession{}, err
	}
	if err := cert.CheckSignature(algorithm, transcript[:], data[certLen:]); err != nil {
		return webSocketSession{}, fmt.Errorf("verify WebSocket identity signature: %w", err)
	}
	session, finished, err := webSocketTraffic(wire, shared, token, clientHash, response, false)
	if err != nil {
		return webSocketSession{}, err
	}
	if err := writeWebSocketFinished(wire, finished.send); err != nil {
		return webSocketSession{}, err
	}
	if err := readWebSocketFinished(wire, finished.recv); err != nil {
		return webSocketSession{}, err
	}
	return session, nil
}

func webSocketSharedKey(priv *ecdh.PrivateKey, public []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(peer)
}

func webSocketResponseKeys(shared []byte, clientHash [sha256.Size]byte) (cipher.AEAD, []byte, error) {
	keys, err := hkdf.Key(sha256.New, shared, clientHash[:], wsDomain+"server identity", chacha20poly1305.KeySize+sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keys)
	aead, err := chacha20poly1305.NewX(keys[:chacha20poly1305.KeySize])
	if err != nil {
		return nil, nil, err
	}
	return aead, bytes.Clone(keys[chacha20poly1305.KeySize:]), nil
}

type webSocketFinished struct {
	send, recv cipher.AEAD
}

// Each Finished has a fixed wire size and a one-use directional key. A
// mismatched token fails authentication without interpreting any wire length.
func writeWebSocketFinished(wire net.Conn, aead cipher.AEAD) error {
	var nonce [chacha20poly1305.NonceSize]byte
	var tag [chacha20poly1305.Overhead]byte
	_, err := wire.Write(aead.Seal(tag[:0], nonce[:], nil, nil))
	return err
}

func readWebSocketFinished(wire net.Conn, aead cipher.AEAD) error {
	var nonce [chacha20poly1305.NonceSize]byte
	var tag [chacha20poly1305.Overhead]byte
	if _, err := io.ReadFull(wire, tag[:]); err != nil {
		return err
	}
	if _, err := aead.Open(nil, nonce[:], tag[:], nil); err != nil {
		return errors.New("invalid WebSocket token confirmation")
	}
	return nil
}

func webSocketResponseLengthMask(maskKey []byte, clientHash [sha256.Size]byte, nonce []byte) uint16 {
	mac := hmac.New(sha256.New, maskKey)
	mac.Write([]byte(wsDomain + "server identity length"))
	mac.Write(clientHash[:])
	mac.Write(nonce)
	var hash [sha256.Size]byte
	return binary.BigEndian.Uint16(mac.Sum(hash[:0]))
}

func webSocketResponseAAD(clientHash [sha256.Size]byte, maskedLength []byte) [sha256.Size + 2]byte {
	var aad [sha256.Size + 2]byte
	copy(aad[:], clientHash[:])
	copy(aad[sha256.Size:], maskedLength)
	return aad
}

func webSocketSignatureInput(clientHash [sha256.Size]byte, nonce, public, cert []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(wsDomain + "identity proof"))
	h.Write(clientHash[:])
	h.Write(nonce)
	h.Write(public)
	certHash := sha256.Sum256(cert)
	h.Write(certHash[:])
	var transcript [sha256.Size]byte
	h.Sum(transcript[:0])
	return transcript
}

func webSocketSignatureAlgorithm(key crypto.PublicKey) (x509.SignatureAlgorithm, crypto.SignerOpts, error) {
	switch key.(type) {
	case *ecdsa.PublicKey:
		return x509.ECDSAWithSHA256, crypto.SHA256, nil
	case ed25519.PublicKey:
		return x509.PureEd25519, crypto.Hash(0), nil
	case *rsa.PublicKey:
		return x509.SHA256WithRSAPSS, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}, nil
	default:
		return x509.UnknownSignatureAlgorithm, nil, errors.New("unsupported WebSocket signing key")
	}
}

func webSocketTraffic(raw net.Conn, shared []byte, token string, clientHash [sha256.Size]byte, response []byte, server bool) (webSocketSession, webSocketFinished, error) {
	h := sha256.New()
	h.Write([]byte(wsDomain + "transcript"))
	h.Write(clientHash[:])
	h.Write(response)
	transcript := h.Sum(nil)
	var secret [2 * sha256.Size]byte
	copy(secret[:sha256.Size], shared)
	psk := sha256.Sum256([]byte(token))
	defer clear(psk[:])
	copy(secret[sha256.Size:], psk[:])
	defer clear(secret[:])
	const trafficSize = 2*chacha20poly1305.KeySize + sha256.Size
	keys, err := hkdf.Key(sha256.New, secret[:], transcript, wsDomain+"traffic and exporter", trafficSize)
	if err != nil {
		return webSocketSession{}, webSocketFinished{}, err
	}
	defer clear(keys)
	client, err := chacha20poly1305.New(keys[:chacha20poly1305.KeySize])
	if err != nil {
		return webSocketSession{}, webSocketFinished{}, err
	}
	serverCipher, err := chacha20poly1305.New(keys[chacha20poly1305.KeySize : 2*chacha20poly1305.KeySize])
	if err != nil {
		return webSocketSession{}, webSocketFinished{}, err
	}
	sendFinished, err := webSocketFinishedKey(secret[:], transcript, "client finished")
	if err != nil {
		return webSocketSession{}, webSocketFinished{}, err
	}
	recvFinished, err := webSocketFinishedKey(secret[:], transcript, "server finished")
	if err != nil {
		return webSocketSession{}, webSocketFinished{}, err
	}
	records := &webSocketRecords{Conn: raw, send: client, recv: serverCipher}
	finished := webSocketFinished{send: sendFinished, recv: recvFinished}
	if server {
		records.send, records.recv = records.recv, records.send
		finished.send, finished.recv = finished.recv, finished.send
	}
	session := webSocketSession{records: records}
	copy(session.exportKey[:], keys[2*chacha20poly1305.KeySize:])
	return session, finished, nil
}

func webSocketFinishedKey(secret, transcript []byte, label string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, transcript, wsDomain+label, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return chacha20poly1305.New(key)
}

type protectedWebSocket struct {
	*stream
	exportKey [sha256.Size]byte
}

func (c *protectedWebSocket) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	if length < 0 || label == "" {
		return nil, errors.New("invalid WebSocket key exporter label or length")
	}
	contextHash := sha256.Sum256(context)
	return hkdf.Key(sha256.New, c.exportKey[:], contextHash[:], wsDomain+"exporter/"+label, length)
}
