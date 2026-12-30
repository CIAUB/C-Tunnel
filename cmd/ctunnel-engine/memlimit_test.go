package main

import (
	"math"
	"runtime/debug"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestComputeAdaptiveMemoryLimit(t *testing.T) {
	tests := []struct {
		name  string
		kind  string
		total uint64
		want  int64
	}{
		{"unknown-fallback-tcp", "tcp", 0, 512 * memMiB},
		{"unknown-fallback-atlas", catalog.MethodAtlas, 0, 512 * memMiB},
		{"vps-512MiB", "tcp", 512 * memMiB, 256 * memMiB},
		{"vps-768MiB", "tcpmux", 768 * memMiB, int64((uint64(768*memMiB)/100)*40 + (uint64(768*memMiB)%100)*40/100)},
		{"vps-1GiB", "ws", 1 * memGiB, 384 * memMiB},
		{"host-just-over-1GiB", "tcp", 1*memGiB + 1, 512 * memMiB},
		{"host-2GiB", "tcp", 2 * memGiB, 1 * memGiB},
		{"host-4GiB", "tcpmux", 4 * memGiB, 2 * memGiB},
		{"host-30.5GiB-tcp", "tcp", 30*memGiB + 512*memMiB, 4 * memGiB},
		{"host-30.5GiB-atlas", catalog.MethodAtlas, 30*memGiB + 512*memMiB, 4 * memGiB},
		{"host-max-uint64", "tcp", math.MaxUint64, 4 * memGiB},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := computeAdaptiveMemoryLimit(tc.kind, tc.total); got != tc.want {
				t.Fatalf("computeAdaptiveMemoryLimit(%q, %d) = %d, want %d", tc.kind, tc.total, got, tc.want)
			}
		})
	}
}

func TestParseMemTotalBytes(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want uint64
	}{
		{"linux-kb", "MemTotal:       32028672 kB\nMemFree: 1000 kB\n", 32028672 * 1024},
		{"lowercase-mb", "MemTotal: 512 mb\n", 512 * memMiB},
		{"uppercase-gb", "MemTotal: 4 GB\n", 4 * memGiB},
		{"bytes", "MemTotal: 1048576 B\n", 1048576},
		{"no-unit-defaults-kb", "MemTotal: 1024\n", 1024 * 1024},
		{"missing", "MemFree: 1024 kB\n", 0},
		{"malformed", "MemTotal: not-a-number kB\n", 0},
		{"empty", "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseMemTotalBytes(tc.in); got != tc.want {
				t.Fatalf("parseMemTotalBytes(%q) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

func TestApplyEngineMemoryLimit(t *testing.T) {
	previous := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(previous)

	wantAdaptive := computeAdaptiveMemoryLimit("tcp", readHostTotalRAMBytes())
	for _, kind := range []string{"tcp", "tcpmux", "wsmux", catalog.MethodAtlas, "dtls-1.3", "eoip"} {
		t.Run("adaptive-"+kind, func(t *testing.T) {
			t.Setenv("GOMEMLIMIT", "")
			debug.SetMemoryLimit(math.MaxInt64)
			restore := applyEngineMemoryLimit(kind)
			if got := debug.SetMemoryLimit(-1); got != wantAdaptive {
				restore()
				t.Fatalf("%s limit = %d, want adaptive %d", kind, got, wantAdaptive)
			}
			restore()
			if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
				t.Fatalf("limit not restored: got %d", got)
			}
		})
	}

	for _, test := range []struct {
		env   string
		start int64
	}{
		{"256MiB", 256 * memMiB},
		{"768MiB", 768 * memMiB},
		{"off", math.MaxInt64},
	} {
		t.Run("override-"+test.env, func(t *testing.T) {
			t.Setenv("GOMEMLIMIT", test.env)
			debug.SetMemoryLimit(test.start)
			restore := applyEngineMemoryLimit("tcp")
			if got := debug.SetMemoryLimit(-1); got != test.start {
				restore()
				t.Fatalf("GOMEMLIMIT=%q was overridden: got %d, want %d", test.env, got, test.start)
			}
			restore()
		})
	}
}
