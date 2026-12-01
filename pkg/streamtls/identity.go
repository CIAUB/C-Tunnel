// Package streamtls provides pinned TLS 1.3 and framed streams for tunnel transports.
package streamtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// IdentityFilename is the persistent TLS identity in the profile store.
const IdentityFilename = "transport-identity.pem"

// IdentityPath returns the transport identity path for a profile store.
func IdentityPath(storeDir string) string {
	return filepath.Join(storeDir, IdentityFilename)
}

// EnsureIdentity returns the current identity's public-key pin, creating the
// identity only if the destination does not exist.
func EnsureIdentity(path string) (string, error) {
	pin, err := IdentityPin(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := createIdentity(path); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		return IdentityPin(path)
	}
	return pin, err
}

// IdentityPin reads the existing listener fingerprint without creating a key.
func IdentityPin(path string) (string, error) {
	cert, err := loadIdentity(path)
	if err != nil {
		return "", err
	}
	pin := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(pin[:]), nil
}

// ServerConfig loads an existing identity for a TLS 1.3 listener.
func ServerConfig(path string) (*tls.Config, error) {
	cert, err := loadIdentity(path)
	if err != nil {
		return nil, err
	}
	config := tls13Config()
	config.Certificates = []tls.Certificate{cert}
	return config, nil
}

// ClientConfig verifies the server through an exact SHA-256 public-key pin.
func ClientConfig(pin string) (*tls.Config, error) {
	expected, valid := decodePin(pin)
	if !valid {
		return nil, errors.New("transport public-key pin must contain 64 hexadecimal digits")
	}

	config := tls13Config()
	// The peer's pinned key is the trust anchor, independent of hostnames and
	// the system root store. VerifyConnection replaces the default CA check.
	config.InsecureSkipVerify = true
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("transport TLS server did not present a certificate")
		}
		leaf := state.PeerCertificates[0]
		actual := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(expected[:], actual[:]) != 1 {
			return errors.New("transport TLS public-key pin mismatch")
		}
		return verifyCertificate(leaf)
	}
	return config, nil
}

// ValidPin reports whether pin encodes exactly 32 bytes in hexadecimal.
func ValidPin(pin string) bool {
	_, valid := decodePin(pin)
	return valid
}

func decodePin(pin string) ([sha256.Size]byte, bool) {
	var decoded [sha256.Size]byte
	if len(pin) != hex.EncodedLen(len(decoded)) {
		return decoded, false
	}
	_, err := hex.Decode(decoded[:], []byte(pin))
	return decoded, err == nil
}

func tls13Config() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
}

func verifyCertificate(cert *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		return fmt.Errorf("verify transport TLS certificate: %w", err)
	}
	return nil
}

func loadIdentity(path string) (tls.Certificate, error) {
	var cert tls.Certificate
	info, err := os.Lstat(path)
	if err != nil {
		return cert, fmt.Errorf("inspect transport identity: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return cert, fmt.Errorf("transport identity %q must be a regular file with owner-only permissions", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return cert, fmt.Errorf("open transport identity: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return cert, fmt.Errorf("inspect open transport identity: %w", err)
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 {
		return cert, fmt.Errorf("transport identity %q changed while opening", path)
	}

	const maxIdentitySize = 64 * 1024
	data, err := io.ReadAll(io.LimitReader(file, maxIdentitySize+1))
	if err != nil {
		return cert, fmt.Errorf("read transport identity: %w", err)
	}
	if len(data) > maxIdentitySize {
		return cert, fmt.Errorf("transport identity %q exceeds %d bytes", path, maxIdentitySize)
	}
	cert, err = tls.X509KeyPair(data, data)
	if err != nil {
		return cert, fmt.Errorf("parse transport identity %q: %w", path, err)
	}
	// Parse explicitly because GODEBUG=x509keypairleaf=0 can omit Leaf.
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return cert, fmt.Errorf("parse transport certificate %q: %w", path, err)
		}
	}
	return cert, verifyCertificate(cert.Leaf)
}

func createIdentity(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create transport identity directory: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate transport private key: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "localhost"},
		DNSNames:    []string{"localhost"},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.AddDate(10, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("generate transport certificate: %w", err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode transport private key: %w", err)
	}

	file, err := os.CreateTemp(dir, ".transport-identity-*")
	if err != nil {
		return fmt.Errorf("create temporary transport identity: %w", err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := pem.Encode(file, &pem.Block{Type: "CERTIFICATE", Bytes: cert}); err != nil {
		return fmt.Errorf("write transport certificate: %w", err)
	}
	if err := pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}); err != nil {
		return fmt.Errorf("write transport private key: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary transport identity: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary transport identity: %w", err)
	}
	// Publishing a fully written file via Link cannot replace a concurrent
	// creator's identity. Readers never observe a partially written key.
	if err := os.Link(file.Name(), path); err != nil {
		return fmt.Errorf("publish transport identity: %w", err)
	}
	return nil
}
