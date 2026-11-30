package localproxy

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Keep the CLI and the panel from interleaving service changes and rollbacks.
func lockServiceDir() (func(), error) {
	if err := os.MkdirAll(Dir, 0o700); err != nil {
		return nil, err
	}
	name := filepath.Join(Dir, ".proxy-service.lock")
	file, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}
