package main

import (
	"fmt"
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

const (
	memMiB = 1 << 20
	memGiB = 1 << 30

	minLowRAMLimit   int64 = 256 * memMiB
	maxLowRAMLimit   int64 = 384 * memMiB
	minLargeRAMLimit int64 = 512 * memMiB
	maxLargeRAMLimit int64 = 4 * memGiB
)

// computeAdaptiveMemoryLimit returns the soft Go runtime memory limit for an
// engine process given host physical RAM in bytes. Low-RAM VPS hosts (<= 1 GiB)
// stay tightly bounded, while larger hosts scale up to 4 GiB to avoid GC
// thrashing under sustained traffic.
func computeAdaptiveMemoryLimit(_ string, totalRAMBytes uint64) int64 {
	if totalRAMBytes == 0 {
		return minLargeRAMLimit
	}
	if totalRAMBytes <= memGiB {
		pct := int64((totalRAMBytes/100)*40 + (totalRAMBytes%100)*40/100)
		return min(max(pct, minLowRAMLimit), maxLowRAMLimit)
	}
	half := totalRAMBytes / 2
	if half >= uint64(maxLargeRAMLimit) {
		return maxLargeRAMLimit
	}
	return max(int64(half), minLargeRAMLimit)
}

func parseMemTotalBytes(meminfo string) uint64 {
	for line := range strings.SplitSeq(meminfo, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		unit := "kB"
		if len(fields) >= 3 {
			unit = fields[2]
		}
		switch strings.ToLower(unit) {
		case "b":
			return v
		case "mb":
			return v * memMiB
		case "gb":
			return v * memGiB
		default:
			return v * 1024
		}
	}
	return 0
}

func readHostTotalRAMBytes() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return parseMemTotalBytes(string(data))
}

// applyEngineMemoryLimit applies an adaptive host-RAM GOMEMLIMIT unless the
// operator explicitly set GOMEMLIMIT (including "off") via environment or drop-in.
func applyEngineMemoryLimit(kind string) func() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return func() {}
	}
	limit := computeAdaptiveMemoryLimit(kind, readHostTotalRAMBytes())
	previous := debug.SetMemoryLimit(limit)
	return func() { debug.SetMemoryLimit(previous) }
}

func formatMemoryLimit(limit int64) string {
	if limit == math.MaxInt64 {
		return "off"
	}
	if limit >= memMiB {
		return fmt.Sprintf("%dMiB", limit>>20)
	}
	return fmt.Sprintf("%dB", limit)
}
