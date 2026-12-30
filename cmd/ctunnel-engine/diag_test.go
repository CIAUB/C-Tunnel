//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func TestSIGUSR1DiagnosticDumpNonDestructive(t *testing.T) {
	// Warm up os/signal's process-wide singleton loop goroutine before baseline.
	warmStop := startDiagSignalHandler(context.Background(), &syncBuffer{})
	warmStop()
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	gBefore := runtime.NumGoroutine()

	var out syncBuffer
	stop := startDiagSignalHandler(context.Background(), &out)

	waitLen := func(minLen int) string {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if out.Len() >= minLen {
				return out.String()
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for SIGUSR1 dump (len=%d, want >= %d)", out.Len(), minLen)
		return ""
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		stop()
		t.Fatalf("send SIGUSR1 #1: %v", err)
	}
	first := waitLen(1)
	for _, field := range []string{
		"diag:",
		"goroutines=",
		"open_fds=",
		"heap_alloc=",
		"heap_inuse=",
		"sys=",
		"num_gc=",
		"gc_cpu_fraction=",
		"gomemlimit=",
		"goroutine profile:",
	} {
		if !strings.Contains(first, field) {
			stop()
			t.Fatalf("SIGUSR1 dump missing %q:\n%s", field, first)
		}
	}
	if len(first) > maxDiagStackBytes+4096 {
		stop()
		t.Fatalf("SIGUSR1 dump exceeded cap: %d bytes", len(first))
	}

	// Verify a second SIGUSR1 is handled while staying alive.
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		stop()
		t.Fatalf("send SIGUSR1 #2: %v", err)
	}
	second := waitLen(len(first) + 1)
	if strings.Count(second, "diag:") < 2 {
		stop()
		t.Fatalf("expected 2 diagnostic dumps, got %d", strings.Count(second, "diag:"))
	}

	stop()
	time.Sleep(20 * time.Millisecond)
	gAfter := runtime.NumGoroutine()
	t.Logf("SIGUSR1 dump bytes=%d goroutines=%d->%d (delta=%+d)", len(first), gBefore, gAfter, gAfter-gBefore)
	if gAfter-gBefore > 0 {
		t.Fatalf("SIGUSR1 handler leaked goroutines: before=%d after=%d", gBefore, gAfter)
	}
}
