package tunnel

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
)

// Both requests read the same original state before either engine acknowledges.
// Their completed edits must survive in one state.json across CLI/panel callers.
func TestConcurrentRealIPEditsMergeDistinctTunnels(t *testing.T) {
	store, err := catalog.LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"first", "second"} {
		tc := iranTunnel("tcpmux", fmt.Sprintf("203.0.113.%d", i+1))
		tc.Name = name
		if err := Normalize(&tc, store.Tunnels); err != nil {
			t.Fatal(err)
		}
		if err := store.Upsert(tc); err != nil {
			t.Fatal(err)
		}
	}
	originalRun, originalDir := Run, L4Dir
	dir, err := os.MkdirTemp("", "ct-merge-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Run, L4Dir = originalRun, originalDir; os.RemoveAll(dir) })
	L4Dir = dir
	reached := make(chan struct{}, 2)
	release := make(chan struct{})
	Run = func(name string, args ...string) (string, error) {
		if name != "systemctl" || len(args) != 2 || args[0] != "is-active" {
			return "", fmt.Errorf("unexpected service query %v", args)
		}
		select {
		case reached <- struct{}{}:
		case <-release:
		}
		<-release
		return "inactive", errors.New("inactive")
	}
	done := make(chan error, 2)
	for _, tc := range store.Tunnels {
		snapshot, err := catalog.LoadStore(store.Dir)
		if err != nil {
			t.Fatal(err)
		}
		tc.SendRealClientIP = true
		go func() {
			handled, err := TryUpdateRealClientIP(snapshot, &tc)
			if !handled && err == nil {
				err = errors.New("live edit fell back to restart")
			}
			done <- err
		}()
	}
	deadline := time.After(4 * time.Second)
	for range 2 {
		select {
		case <-reached:
		case <-deadline:
			close(release)
			<-done
			<-done
			t.Fatal("concurrent reloads did not reach acknowledgment")
		}
	}
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	merged, err := catalog.LoadStore(store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range merged.Tunnels {
		if !tc.SendRealClientIP {
			t.Fatalf("lost live edit to %s", tc.Name)
		}
	}
}
