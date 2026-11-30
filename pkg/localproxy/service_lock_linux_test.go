package localproxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestServiceLockExcludesAnotherOpenFile(t *testing.T) {
	dir := Dir
	Dir = t.TempDir()
	t.Cleanup(func() { Dir = dir })

	release, err := lockServiceDir()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	other, err := os.OpenFile(filepath.Join(Dir, ".proxy-service.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("concurrent lock returned %v, want EWOULDBLOCK", err)
	}
	release()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("lock was unavailable after release: %v", err)
	}
}
