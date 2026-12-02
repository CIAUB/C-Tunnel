package tunnel

import "golang.org/x/sys/unix"

// Match systemd's ActiveEnterTimestampMonotonic clock, which excludes time
// spent suspended and is independent of changes to the wall clock.
func monotonicMicros() uint64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return uint64(ts.Sec)*1_000_000 + uint64(ts.Nsec)/1_000
}
