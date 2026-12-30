//go:build linux

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"syscall"
)

const maxDiagStackBytes = 32 << 10

func countOpenFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func formatDiagSnapshot() []byte {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	limit := debug.SetMemoryLimit(-1)

	var out bytes.Buffer
	fmt.Fprintf(&out,
		"diag: goroutines=%d open_fds=%d heap_alloc=%d heap_inuse=%d sys=%d num_gc=%d gc_cpu_fraction=%.6f gomemlimit=%s\n",
		runtime.NumGoroutine(),
		countOpenFDs(),
		ms.HeapAlloc,
		ms.HeapInuse,
		ms.Sys,
		ms.NumGC,
		ms.GCCPUFraction,
		formatMemoryLimit(limit),
	)

	var stacks bytes.Buffer
	if prof := pprof.Lookup("goroutine"); prof != nil {
		_ = prof.WriteTo(&stacks, 1)
	}
	b := stacks.Bytes()
	if len(b) > maxDiagStackBytes {
		out.Write(b[:maxDiagStackBytes])
		out.WriteString("\n... [truncated]\n")
	} else {
		out.Write(b)
	}
	return out.Bytes()
}

// startDiagSignalHandler dumps a compact diagnostic snapshot to w on SIGUSR1
// without exiting or disrupting active tunnels.
func startDiagSignalHandler(ctx context.Context, w io.Writer) func() {
	if w == nil {
		w = os.Stderr
	}
	hctx, cancel := context.WithCancel(ctx)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer signal.Stop(ch)
		for {
			select {
			case <-hctx.Done():
				return
			case <-ch:
				_, _ = w.Write(formatDiagSnapshot())
			}
		}
	}()
	return func() {
		cancel()
		signal.Stop(ch)
		<-done
	}
}
