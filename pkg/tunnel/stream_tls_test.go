package tunnel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/streamtls"
)

func TestProtectedStreamSetupFromDialer(t *testing.T) {
	oldRun := Run
	Run = func(string, ...string) (string, error) { return "", errors.New("unit inactive") }
	t.Cleanup(func() { Run = oldRun })

	dialStore, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listenStore, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dialer := iranTunnel("wssmux", "203.0.113.2")
	dialer.Name, dialer.Role, dialer.Reverse = "kh-stream", "kharej", true
	dialer.Token = catalog.GenerateToken()
	dialer.StreamTLS, dialer.StreamPadding, dialer.StreamJitterMS = true, 64, 5
	dialer.StreamEdge = "edge.example:8443"
	if err := Create(dialStore, &dialer); err != nil {
		t.Fatal(err)
	}
	if err := Apply(dialer); !errors.Is(err, ErrStreamPeerIdentityRequired) {
		t.Fatalf("start without listener identity: %v", err)
	}

	listener := streamSetupPeer(t, dialer)
	if err := Import(listenStore, &listener); err != nil {
		t.Fatal(err)
	}
	if !streamtls.ValidPin(listener.StreamPin) || !IsPassivePeer(listener) {
		t.Fatal("listener import did not provision a public fingerprint")
	}
	returned := streamSetupPeer(t, listener)
	if err := Import(dialStore, &returned); err != nil {
		t.Fatal(err)
	}
	if returned.Name != dialer.Name || returned.StreamPin != listener.StreamPin || len(dialStore.Tunnels) != 1 {
		t.Fatal("return link must complete the existing dialing tunnel with the listener fingerprint")
	}
	legacy := catalog.PeerConfig(listener)
	legacy.StreamTLS = false
	if err := Import(dialStore, &legacy); !errors.Is(err, errStreamProtectionDowngrade) {
		t.Fatalf("unprotected link attempted to replace protected tunnel: %v", err)
	}

	env, err := ParseEnv(EnvPath(dialStore.Dir, returned.Name))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"STREAM_TLS": "1", "STREAM_PIN": listener.StreamPin, "STREAM_PADDING": "64",
		"STREAM_JITTER_MS": "5", "STREAM_EDGE": "edge.example:8443",
	} {
		if env[key] != want {
			t.Errorf("%s = %q, want %q", key, env[key], want)
		}
	}
}

func streamSetupPeer(t *testing.T, tc catalog.TunnelConfig) catalog.TunnelConfig {
	t.Helper()
	link, err := catalog.EncodeSetupLink(tc)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "ctunnel://"))
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct{ Name, Method, Token string }
	if err := json.Unmarshal(raw, &legacy); err != nil || legacy.Name != "" || legacy.Method != "" || legacy.Token != "" {
		t.Fatal("protected link could be interpreted as an unprotected legacy tunnel")
	}
	peer, err := catalog.DecodeSetupLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func TestProtectedStreamRejectsIncompatibleBackup(t *testing.T) {
	tc := iranTunnel("tcp", "203.0.113.2")
	tc.StreamTLS, tc.BackupMethod = true, "udp"
	if err := Normalize(&tc, nil); err == nil {
		t.Fatal("accepted UDP backup for protected TCP")
	}
	tc.BackupMethod = "wsmux"
	if err := Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
}

func TestQUICDatagramSetup(t *testing.T) {
	oldRun := Run
	Run = func(string, ...string) (string, error) { return "", errors.New("unit inactive") }
	t.Cleanup(func() { Run = oldRun })

	for _, mode := range []struct {
		name, role string
		direct     bool
	}{
		{"direct", "iran", true},
		{"reverse", "kharej", false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			store, err := catalog.LoadStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			listenerStore, err := catalog.LoadStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dialer := iranTunnel("quic-datagram", "203.0.113.2")
			dialer.Role, dialer.DirectL4 = mode.role, mode.direct
			dialer.Token = catalog.GenerateToken()
			dialer.QUICObfuscate, dialer.QUICCongestion = true, " BBR "
			if mode.direct {
				if err := Create(store, &dialer); err == nil {
					t.Fatal("new Direct QUIC was accepted")
				}
				if err := store.Upsert(dialer); err != nil {
					t.Fatal(err)
				}
				if err := Save(store, &dialer); err != nil {
					t.Fatal(err)
				}
			} else if err := Create(store, &dialer); err != nil {
				t.Fatal(err)
			}
			if !dialer.InterfaceLess() || dialer.Reverse == mode.direct || IsPassivePeer(dialer) || !dialer.StreamTLS {
				t.Fatalf("invalid dialing mode: %+v", dialer)
			}
			if err := Apply(dialer); !errors.Is(err, ErrStreamPeerIdentityRequired) {
				t.Fatalf("start without listener fingerprint: %v", err)
			}
			listener := streamSetupPeer(t, dialer)
			if mode.direct {
				listener.Name = MirrorName(listener.Name, listener.Role)
				if err := listenerStore.Upsert(listener); err != nil {
					t.Fatal(err)
				}
			}
			if err := Import(listenerStore, &listener); err != nil {
				t.Fatal(err)
			}
			if !IsPassivePeer(listener) || !streamtls.ValidPin(listener.StreamPin) {
				t.Fatal("listener did not provision a fingerprint")
			}
			returned := streamSetupPeer(t, listener)
			if err := Import(store, &returned); err != nil {
				t.Fatal(err)
			}
			if returned.StreamPin != listener.StreamPin || !returned.QUICObfuscate || returned.QUICCongestion != "bbr" {
				t.Fatal("listener fingerprint or QUIC options lost during pairing")
			}
			env, err := ParseEnv(EnvPath(store.Dir, returned.Name))
			if err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{"STREAM_TLS": "1", "STREAM_PIN": listener.StreamPin, "QUIC_OBFUSCATE": "1", "QUIC_CONGESTION": "bbr"} {
				if env[key] != want {
					t.Errorf("%s = %q, want %q", key, env[key], want)
				}
			}
		})
	}
}

func TestRestoreChecksListenerIdentityBeforeAnyTunnel(t *testing.T) {
	for _, missing := range []bool{false, true} {
		dir := t.TempDir()
		listener := iranTunnel("wssmux", "203.0.113.2")
		listener.Name, listener.StreamTLS, listener.StreamPin = "pinned", true, strings.Repeat("f", 64)
		other := iranTunnel("tcp", "203.0.113.8")
		other.Name = "first"
		if !missing {
			if _, err := streamtls.EnsureIdentity(streamtls.IdentityPath(dir)); err != nil {
				t.Fatal(err)
			}
		}
		data, err := json.Marshal(BackupFile{Format: BackupFormatV2, Tunnels: []catalog.TunnelConfig{other, listener}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = RestoreBackup(dir, data, true)
		if err == nil || !strings.Contains(err.Error(), "listener identity") {
			t.Fatalf("missing=%v, error=%v", missing, err)
		}
		store, err := catalog.LoadStore(dir)
		if err != nil || len(store.Tunnels) != 0 {
			t.Fatalf("partially restored: %v, %v", store, err)
		}
		if missing {
			if _, err := os.Stat(streamtls.IdentityPath(dir)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("generated identity during preflight: %v", err)
			}
		}
	}
}

func TestRestoreMatchingListenerPreservesPin(t *testing.T) {
	oldRun := Run
	Run = func(string, ...string) (string, error) { return "", nil }
	t.Cleanup(func() { Run = oldRun })
	dir := t.TempDir()
	pin, err := streamtls.EnsureIdentity(streamtls.IdentityPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	tc := iranTunnel("wssmux", "203.0.113.2")
	tc.Name, tc.StreamTLS, tc.StreamPin = "paired", true, pin
	data, err := json.Marshal(BackupFile{Format: BackupFormatV2, Tunnels: []catalog.TunnelConfig{tc}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := RestoreBackup(dir, data, false)
	if err != nil || len(res.Created) != 1 || len(res.Failed) != 0 {
		t.Fatalf("restore failed: %+v, %v", res, err)
	}
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := st.Find(tc.Name); !ok || got.StreamPin != pin {
		t.Fatal("paired identity not preserved")
	}
}
