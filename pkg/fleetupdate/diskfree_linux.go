//go:build linux

package fleetupdate

import "golang.org/x/sys/unix"

func freeDiskBytes(path string) uint64 {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0
	}
	return st.Bavail * uint64(st.Bsize)
}
