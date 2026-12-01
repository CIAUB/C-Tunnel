package localproxy

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

const (
	unitName = "ctunnel-proxy.service"
	unitPath = "/etc/systemd/system/" + unitName
)

//go:embed ctunnel-proxy.service
var unitBody []byte

var serviceMu sync.Mutex

func withServiceLock(operation func() error) error {
	serviceMu.Lock()
	defer serviceMu.Unlock()
	release, err := lockServiceDir()
	if err != nil {
		return fmt.Errorf("lock built-in proxy service: %w", err)
	}
	defer release()
	return operation()
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(out))
		if message == "" {
			return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
		}
		return fmt.Errorf("systemctl %s: %s: %w", strings.Join(args, " "), message, err)
	}
	return nil
}

// EnableService saves c as enabled, installs the unit and (re)starts it.
func EnableService(c Config) error {
	return withServiceLock(func() error { return enableService(c, unitPath, systemctl) })
}

func enableService(c Config, dest string, manage func(...string) error) error {
	c.Enabled = true
	if err := c.Validate(); err != nil {
		return err
	}
	previousData, err := os.ReadFile(path())
	hadConfig := err == nil
	if !hadConfig && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	previousEnabled := hadConfig && Load().Enabled
	wasRunning := previousEnabled && manage("is-active", "--quiet", unitName) == nil
	if err := os.WriteFile(dest, unitBody, 0o644); err != nil {
		return err
	}
	if err := manage("daemon-reload"); err != nil {
		return err
	}
	if err := Save(c); err != nil {
		return err
	}
	restore := func() error {
		if hadConfig {
			return writeConfig(previousData)
		}
		return os.Remove(path())
	}
	rollback := func(cause error, restartAttempted bool) error {
		if err := restore(); err != nil {
			return errors.Join(cause, fmt.Errorf("restore proxy config: %w", err))
		}
		switch {
		case wasRunning && restartAttempted:
			return errors.Join(cause, manage("restart", unitName))
		case !previousEnabled:
			return errors.Join(cause, manage("disable", "--now", unitName))
		case restartAttempted:
			// Cancel a pending Restart=on-failure for a previously stopped unit.
			return errors.Join(cause, manage("stop", unitName))
		default:
			return cause
		}
	}
	if err := manage("enable", unitName); err != nil {
		return rollback(err, false)
	}
	if err := manage("restart", unitName); err != nil {
		return rollback(err, true)
	}
	return nil
}

// DisableService stops the proxy and keeps it off across reboots.
func DisableService() error {
	return withServiceLock(disableService)
}

func disableService() error {
	if _, err := os.Stat(unitPath); err == nil {
		if err := systemctl("disable", "--now", unitName); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c := Load()
	c.Enabled = false
	return Save(c)
}

// Running reports whether the proxy service is active.
func Running() bool {
	return exec.Command("systemctl", "is-active", "--quiet", unitName).Run() == nil
}

// Remove stops the proxy and deletes its unit (used by uninstall).
func Remove() {
	_ = withServiceLock(func() error {
		_ = systemctl("disable", "--now", unitName)
		_ = os.Remove(unitPath)
		_ = os.Remove(path())
		return nil
	})
}
