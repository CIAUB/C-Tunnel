package tunnel

import (
	"ctunnel/pkg/catalog"
	"strings"
	"testing"
)

func TestReadyRequiresCurrentEngineInvocationForPacketAndStreamTransports(t *testing.T) {
	prev, orig := EngineReadyDir, Run
	EngineReadyDir = t.TempDir()
	t.Cleanup(func() { EngineReadyDir, Run = prev, orig })
	current := strings.Repeat("a", 32)
	old := strings.Repeat("b", 32)
	state := "active"
	var lastCommand string
	Run = func(n string, args ...string) (string, error) {
		lastCommand = strings.Join(args, " ")
		if args[0] == "is-active" {
			return state, nil
		}
		return "InvocationID=" + current + "\nActiveState=" + state, nil
	}
	for _, kind := range []string{"faketcp", "icmp", "game-dtls", "stealth-ws", "tcp"} {
		tc := catalog.TunnelConfig{Name: kind, Method: kind, Role: "iran", Reverse: true}
		if FailoverReady(tc) {
			t.Fatalf("%s ready before initialization", kind)
		}
		if err := MarkEngineReady(tc.Name, old); err != nil {
			t.Fatal(err)
		}
		if FailoverReady(tc) {
			t.Fatal("a previous invocation was accepted")
		}
		if err := MarkEngineReady(tc.Name, current); err != nil {
			t.Fatal(err)
		}
		if !FailoverReady(tc) {
			t.Fatalf("%s ready marker missed", kind)
		}
		state = "failed"
		if FailoverReady(tc) {
			t.Fatal("failed service is ready")
		}
		state = "active"
	}
	wg := catalog.TunnelConfig{Name: "wg-a", Method: "wireguard", Role: "iran", Reverse: true}
	if !FailoverReady(wg) || lastCommand != "is-active ctunnel@wg-a.service" {
		t.Fatalf("wireguard readiness using %s", lastCommand)
	}
	state = "activating"
	if FailoverReady(wg) {
		t.Fatal("oneshot still starting")
	}
}
