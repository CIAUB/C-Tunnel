package fleetupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// InstallPaths configures target directories for atomic bundle application.
type InstallPaths struct {
	BinDir     string
	LibDir     string
	SystemdDir string
}

// DefaultInstallPaths returns the standard Linux installation paths for C-Tunnel.
func DefaultInstallPaths() InstallPaths {
	return InstallPaths{
		BinDir:     "/usr/local/bin",
		LibDir:     "/usr/local/lib/ctunnel",
		SystemdDir: "/etc/systemd/system",
	}
}

// ApplierHooks allows deterministic unit tests without touching host systemd or binaries.
type ApplierHooks struct {
	VerifyBinary        func(ctx context.Context, binaryPath string) (string, error)
	DaemonReload        func(ctx context.Context) error
	ListActiveUnits     func(ctx context.Context) ([]string, error)
	RestartUnit         func(ctx context.Context, unit string) error
	ScheduleSelfRestart func(unit string)
}

// Applier performs pre-apply verification, atomic replacement, systemd reloads,
// active-only service restarts, and automatic rollback on any failure.
type Applier struct {
	Paths InstallPaths
	Hooks ApplierHooks
}

// NewApplier returns an Applier configured with standard Linux paths and systemd hooks.
func NewApplier() *Applier {
	return &Applier{Paths: DefaultInstallPaths()}
}

// ApplyResult summarizes an applied release bundle.
type ApplyResult struct {
	Version          string
	Restarted        []string
	DeferredSelfUnit string
}

type fileOp struct {
	src       string
	dst       string
	tmp       string
	bak       string
	mode      os.FileMode
	normalize bool
	existed   bool
	replaced  bool
}

func defaultVerifyBinary(ctx context.Context, binaryPath string) (string, error) {
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(vctx, binaryPath, "version").Output()
	if err != nil {
		return "", fmt.Errorf("pre-apply binary check failed: %w", err)
	}
	text := strings.TrimSpace(string(out))
	if !strings.HasPrefix(text, "ctunnel ") {
		return "", fmt.Errorf("pre-apply binary check returned unexpected output %q", text)
	}
	return strings.TrimSpace(strings.TrimPrefix(text, "ctunnel ")), nil
}

func defaultDaemonReload(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(rctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isRestartableState(state string) bool {
	switch strings.TrimSpace(state) {
	case "active", "activating", "reloading":
		return true
	default:
		return false
	}
}

func defaultListActiveUnits(ctx context.Context) ([]string, error) {
	patterns := []string{"ctunnel-engine@*.service", "ctunnel@*.service"}
	seen := make(map[string]bool)
	var units []string
	for _, pat := range patterns {
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		out, err := exec.CommandContext(lctx, "systemctl", "list-units", "--all", "--type=service", "--plain", "--no-legend", pat).Output()
		cancel()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			name, activeState := fields[0], fields[2]
			if !strings.HasSuffix(name, ".service") || seen[name] {
				continue
			}
			if isRestartableState(activeState) {
				seen[name] = true
				units = append(units, name)
			}
		}
	}
	for _, fixed := range []string{"ctunnel-panel.service", "ctunnel-proxy.service", "ctunnel-agent.service"} {
		if seen[fixed] {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, _ := exec.CommandContext(sctx, "systemctl", "is-active", fixed).Output()
		cancel()
		if isRestartableState(string(out)) {
			seen[fixed] = true
			units = append(units, fixed)
		}
	}
	return units, nil
}

func defaultRestartUnit(ctx context.Context, unit string) error {
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(rctx, "systemctl", "restart", unit).CombinedOutput(); err != nil {
		return fmt.Errorf("restart %s: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultScheduleSelfRestart(unit string) {
	// Schedule via transient systemd timer so the restarting unit can flush its
	// final RPC/HTTP response before systemd stops it.
	safeUnit := "ctunnel-fleet-restart-" + fmt.Sprintf("%d", time.Now().UnixNano())
	cmd := exec.Command("systemd-run", "--on-active=1s", "--unit="+safeUnit, "--collect", "--quiet",
		"systemctl", "restart", unit)
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}

func copyFileNormalized(src, dst string, mode os.FileMode, normalizeCRLF bool) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	buf := make([]byte, StreamChunkSize)
	if normalizeCRLF {
		var prevCR bool
		for {
			n, rerr := in.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if prevCR {
					if chunk[0] != '\n' {
						if _, werr := out.Write([]byte{'\r'}); werr != nil {
							_ = out.Close()
							return werr
						}
					}
					prevCR = false
				}
				if chunk[len(chunk)-1] == '\r' {
					prevCR = true
					chunk = chunk[:len(chunk)-1]
				}
				chunk = bytes.ReplaceAll(chunk, []byte("\r\n"), []byte("\n"))
				if len(chunk) > 0 {
					if _, werr := out.Write(chunk); werr != nil {
						_ = out.Close()
						return werr
					}
				}
			}
			if errors.Is(rerr, io.EOF) {
				if prevCR {
					if _, werr := out.Write([]byte{'\r'}); werr != nil {
						_ = out.Close()
						return werr
					}
				}
				break
			}
			if rerr != nil {
				_ = out.Close()
				return rerr
			}
		}
	} else {
		if _, err := io.CopyBuffer(out, in, buf); err != nil {
			_ = out.Close()
			return err
		}
	}
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func backupExisting(dst, bak string) (bool, error) {
	info, err := os.Lstat(dst)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(dst)
		if err != nil {
			return false, err
		}
		if err := os.Symlink(target, bak); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := copyFileNormalized(dst, bak, info.Mode().Perm(), false); err != nil {
		return false, err
	}
	return true, nil
}

// Apply verifies the staged bundle, replaces all files atomically with backups,
// reloads systemd, restarts only active services (deferring selfUnit), and
// rolls back every replaced file if any step fails.
func (a *Applier) Apply(ctx context.Context, jobID string, bundle *VerifiedBundle, selfUnit string) (*ApplyResult, error) {
	if bundle == nil {
		return nil, errors.New("nil verified bundle")
	}
	if jobID == "" {
		return nil, errors.New("missing job ID")
	}
	paths := a.Paths
	if paths.BinDir == "" || paths.LibDir == "" || paths.SystemdDir == "" {
		paths = DefaultInstallPaths()
	}
	verifyFn := a.Hooks.VerifyBinary
	if verifyFn == nil {
		verifyFn = defaultVerifyBinary
	}
	reloadFn := a.Hooks.DaemonReload
	if reloadFn == nil {
		reloadFn = defaultDaemonReload
	}
	listFn := a.Hooks.ListActiveUnits
	if listFn == nil {
		listFn = defaultListActiveUnits
	}
	restartFn := a.Hooks.RestartUnit
	if restartFn == nil {
		restartFn = defaultRestartUnit
	}
	selfRestartFn := a.Hooks.ScheduleSelfRestart
	if selfRestartFn == nil {
		selfRestartFn = defaultScheduleSelfRestart
	}

	newVersion, err := verifyFn(ctx, bundle.MainBinary)
	if err != nil {
		return nil, err
	}

	for _, dir := range []string{paths.BinDir, paths.LibDir, paths.SystemdDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("prepare target dir %s: %w", dir, err)
		}
	}

	// Capture active services before replacing files so we never start inactive units
	// and know exactly which services to restart on apply or rollback.
	activeUnits, err := listFn(ctx)
	if err != nil {
		return nil, fmt.Errorf("list active units: %w", err)
	}

	ops := []fileOp{
		{
			src:  bundle.MainBinary,
			dst:  filepath.Join(paths.BinDir, "ctunnel"),
			mode: 0o755,
		},
		{
			src:  bundle.EngineBinary,
			dst:  filepath.Join(paths.BinDir, "ctunnel-engine"),
			mode: 0o755,
		},
		{
			src:       bundle.KernelScript,
			dst:       filepath.Join(paths.LibDir, "ctunnel-kernel"),
			mode:      0o755,
			normalize: true,
		},
	}
	for _, unit := range allowedUnits {
		if src, ok := bundle.Units[unit]; ok {
			ops = append(ops, fileOp{
				src:       src,
				dst:       filepath.Join(paths.SystemdDir, unit),
				mode:      0o644,
				normalize: true,
			})
		}
	}
	for i := range ops {
		ops[i].tmp = ops[i].dst + ".tmp." + jobID
		ops[i].bak = ops[i].dst + ".bak." + jobID
	}

	linkPath := filepath.Join(paths.BinDir, "c-tunnel")
	linkTmp := linkPath + ".tmp." + jobID
	cleanupTemp := func() {
		for _, op := range ops {
			_ = os.Remove(op.tmp)
		}
		_ = os.Remove(linkTmp)
	}
	cleanupBackups := func() {
		for _, op := range ops {
			_ = os.Remove(op.bak)
		}
	}
	rollback := func(cause error, reloadAndRestart bool) error {
		cleanupTemp()
		var anyRestored bool
		var rbErrs []error
		for i := len(ops) - 1; i >= 0; i-- {
			op := ops[i]
			if !op.replaced {
				continue
			}
			anyRestored = true
			if op.existed {
				if err := os.Rename(op.bak, op.dst); err != nil {
					rbErrs = append(rbErrs, fmt.Errorf("restore %s: %w", op.dst, err))
				}
			} else {
				if err := os.Remove(op.dst); err != nil && !os.IsNotExist(err) {
					rbErrs = append(rbErrs, fmt.Errorf("remove %s: %w", op.dst, err))
				}
			}
		}
		cleanupBackups()
		if anyRestored && reloadAndRestart {
			rbCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = reloadFn(rbCtx)
			for _, u := range activeUnits {
				if u == selfUnit {
					continue
				}
				_ = restartFn(rbCtx, u)
			}
		}
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w (rollback errors: %v)", cause, rbErrs)
		}
		return fmt.Errorf("%w (rolled back)", cause)
	}

	for i := range ops {
		if err := copyFileNormalized(ops[i].src, ops[i].tmp, ops[i].mode, ops[i].normalize); err != nil {
			cleanupTemp()
			cleanupBackups()
			return nil, fmt.Errorf("stage %s: %w", ops[i].dst, err)
		}
		existed, err := backupExisting(ops[i].dst, ops[i].bak)
		if err != nil {
			cleanupTemp()
			cleanupBackups()
			return nil, fmt.Errorf("backup %s: %w", ops[i].dst, err)
		}
		ops[i].existed = existed
	}

	for i := range ops {
		if err := os.Rename(ops[i].tmp, ops[i].dst); err != nil {
			return nil, rollback(fmt.Errorf("replace %s: %w", ops[i].dst, err), true)
		}
		ops[i].replaced = true
	}

	// Keep the c-tunnel symlink pointed at ctunnel atomically.
	_ = os.Remove(linkTmp)
	if err := os.Symlink(filepath.Join(paths.BinDir, "ctunnel"), linkTmp); err == nil {
		if err := os.Rename(linkTmp, linkPath); err != nil {
			_ = os.Remove(linkTmp)
		}
	}

	if err := reloadFn(ctx); err != nil {
		return nil, rollback(err, true)
	}

	var restarted []string
	var deferredSelf string
	for _, u := range activeUnits {
		if u == selfUnit {
			deferredSelf = u
			continue
		}
		if err := restartFn(ctx, u); err != nil {
			return nil, rollback(err, true)
		}
		restarted = append(restarted, u)
	}
	cleanupBackups()

	if deferredSelf != "" {
		selfRestartFn(deferredSelf)
	}
	return &ApplyResult{
		Version:          newVersion,
		Restarted:        restarted,
		DeferredSelfUnit: deferredSelf,
	}, nil
}
