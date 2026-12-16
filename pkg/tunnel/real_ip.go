package tunnel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"ctunnel/pkg/catalog"
)

// TryUpdateRealClientIP applies a single-option edit without restarting the
// engine. Other edits continue through the usual Save and Apply lifecycle.
func TryUpdateRealClientIP(st *catalog.Store, proposed *catalog.TunnelConfig) (bool, error) {
	handled, _, err := tryUpdateRealClientIP(st, proposed)
	return handled, err
}

func tryUpdateRealClientIP(st *catalog.Store, proposed *catalog.TunnelConfig) (handled, running bool, err error) {
	old, ok := st.Find(proposed.Name)
	if !ok || !old.InterfaceLess() {
		return false, false, nil
	}
	if err := validateSelection(*proposed, old); err != nil {
		return true, false, err
	}
	next := *proposed
	var others []catalog.TunnelConfig
	for _, tc := range st.Tunnels {
		if tc.Name != old.Name {
			others = append(others, tc)
		}
	}
	if err := Normalize(&next, others); err != nil {
		return true, false, err
	}
	if old.StreamTLS && IsPassivePeer(old) && next.StreamPin == "" {
		next.StreamPin = old.StreamPin
	}
	expected := old
	expected.SendRealClientIP = next.SendRealClientIP
	if !sameStoredConfig(expected, next) {
		return false, false, nil
	}
	unlock, err := lockConfigChange(st.Dir, old.Name)
	if err != nil {
		return true, false, err
	}
	defer unlock()
	if _, err := loadRealIPSnapshot(st.Dir, old); err != nil {
		return true, false, err
	}
	active := Effective(old)
	if old.SendRealClientIP == next.SendRealClientIP {
		raw, err := os.ReadFile(EnvPath(st.Dir, active.Name))
		if errors.Is(err, os.ErrNotExist) {
			return false, false, nil
		}
		if err != nil {
			return true, false, err
		}
		if string(raw) != Env(active) {
			return false, false, nil
		}
		running, err := reloadRealIP(active)
		if err != nil {
			return true, false, err
		}
		*proposed = next
		// Only an acknowledged running engine has completed a live edit.
		// A stopped tunnel keeps the caller's usual save/start lifecycle.
		return running, running, nil
	}
	updated := active
	updated.SendRealClientIP = next.SendRealClientIP
	if err := WriteEnv(st.Dir, updated); err != nil {
		return true, false, err
	}
	restore := func(cause error) error {
		if err := WriteEnv(st.Dir, active); err != nil {
			return errors.Join(cause, err)
		}
		_, reloadErr := reloadRealIP(active)
		return errors.Join(cause, reloadErr)
	}
	running, err = reloadRealIP(active)
	if err != nil {
		return true, false, restore(err)
	}
	current, err := commitRealIPChange(st.Dir, old, next)
	if err != nil {
		return true, false, restore(err)
	}
	*st, *proposed = *current, next
	return true, running, nil
}

func reloadRealIP(active catalog.TunnelConfig) (bool, error) {
	conn, err := net.DialTimeout("unix", RealIPReloadSocket(active.Name), 2*time.Second)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			// An idle tunnel has no endpoint. Bus errors and transitional
			// service states cannot confirm that the engine is stopped.
			state, statusErr := Run("systemctl", "is-active", Unit(active))
			switch strings.TrimSpace(state) {
			case "inactive", "failed":
				return false, nil
			}
			if statusErr != nil {
				return false, fmt.Errorf("cannot confirm engine state: %w", statusErr)
			}
		}
		return false, fmt.Errorf("contact running engine for live update: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return false, err
	}
	reply, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil {
		return false, err
	}
	if reply != "ok\n" {
		return false, fmt.Errorf("engine declined live update: %s", strings.TrimSpace(reply))
	}
	return true, nil
}

// The runtime acknowledgment can block. Serialize only the final reload,
// merge and atomic rename across different tunnels' live-edit transactions.
func commitRealIPChange(dir string, old, next catalog.TunnelConfig) (*catalog.Store, error) {
	unlock, err := lockStateCommit(filepath.Join(dir, ".real-ip-state.lock"))
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := loadRealIPSnapshot(dir, old)
	if err != nil {
		return nil, err
	}
	if err := st.Upsert(next); err != nil {
		return nil, err
	}
	return st, nil
}

func loadRealIPSnapshot(dir string, old catalog.TunnelConfig) (*catalog.Store, error) {
	current, err := catalog.LoadStore(dir)
	if err != nil {
		return nil, err
	}
	if actual, ok := current.Find(old.Name); !ok || !sameStoredConfig(old, actual) {
		return nil, fmt.Errorf("%s changed during the edit; reopen its settings", old.Name)
	}
	return current, nil
}

// Compare the serialized configuration, including the omitempty semantics used
// by browser forms and state.json for empty port and alternate address lists.
func sameStoredConfig(a, b catalog.TunnelConfig) bool {
	left, err := json.Marshal(a)
	right, otherErr := json.Marshal(b)
	return err == nil && otherErr == nil && bytes.Equal(left, right)
}

func RealIPReloadSocket(name string) string {
	return filepath.Join(L4Dir, Dev(name), "real-ip.sock")
}
