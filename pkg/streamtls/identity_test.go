package streamtls_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ctunnel/pkg/streamtls"
)

func TestEnsureIdentityConcurrent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	path := streamtls.IdentityPath(dir)
	const workers = 16
	var wg sync.WaitGroup
	pins := make(chan string, workers)
	for range workers {
		wg.Go(func() {
			pin, err := streamtls.EnsureIdentity(path)
			if err != nil {
				t.Errorf("EnsureIdentity: %v", err)
				return
			}
			pins <- pin
		})
	}
	wg.Wait()
	close(pins)

	first := <-pins
	if !streamtls.ValidPin(first) || first != strings.ToLower(first) {
		t.Fatalf("invalid generated pin %q", first)
	}
	for pin := range pins {
		if pin != first {
			t.Fatalf("generated multiple pins: %s and %s", first, pin)
		}
	}
	for path, mode := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Fatalf("%s permissions = %o, want %o", path, info.Mode().Perm(), mode)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != streamtls.IdentityFilename {
		t.Fatalf("unexpected files in store: %v", entries)
	}
}

func TestServerIdentityRequiresExistingValidFile(t *testing.T) {
	path := streamtls.IdentityPath(t.TempDir())
	if _, err := streamtls.ServerConfig(path); err == nil {
		t.Fatal("ServerConfig accepted a missing identity")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("ServerConfig created an identity: %v", err)
	}
	const malformed = "invalid identity"
	if err := os.WriteFile(path, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := streamtls.EnsureIdentity(path); err == nil {
		t.Fatal("EnsureIdentity accepted an invalid identity")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != malformed {
		t.Fatalf("existing identity changed: %q, %v", got, err)
	}
}

func TestClientVerifiesPinnedCertificateValidity(t *testing.T) {
	path := streamtls.IdentityPath(t.TempDir())
	pin, err := streamtls.EnsureIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	server, err := streamtls.ServerConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	leaf := server.Certificates[0].Leaf
	if want := fmt.Sprintf("%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo)); pin != want {
		t.Fatalf("pin = %s, want %s", pin, want)
	}
	client, err := streamtls.ClientConfig(pin)
	if err != nil {
		t.Fatal(err)
	}
	expired := *leaf
	expired.NotAfter = time.Now().Add(-time.Minute)
	err = client.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{&expired}})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("pinned expired certificate returned %v", err)
	}
}
