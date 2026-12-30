package hostip

import (
	"slices"
	"testing"
)

func TestIfaceSnapshotCacheAndReset(t *testing.T) {
	ResetCache()
	if !OnInterface("127.0.0.1") {
		t.Fatal("expected loopback address to be reported on interface")
	}
	if OnInterface("not-an-ip") {
		t.Fatal("expected invalid input to return false")
	}

	l4 := Local4List()
	l4Copy := slices.Clone(l4)
	if len(l4) > 0 {
		l4[0] = "mutated"
		if got := Local4List(); got[0] != l4Copy[0] {
			t.Fatalf("caller mutation leaked into cache: got %q want %q", got[0], l4Copy[0])
		}
		if got := Local4(); got != l4Copy[0] {
			t.Fatalf("Local4 mismatch: got %q want %q", got, l4Copy[0])
		}
	}

	l6 := Local6List()
	if len(l6) > 0 {
		orig := l6[0]
		l6[0] = "mutated"
		if got := Local6(); got != orig {
			t.Fatalf("Local6 mutation leaked into cache: got %q want %q", got, orig)
		}
	}

	ResetCache()
	ifaceSnap.mu.RLock()
	expired := ifaceSnap.expires.IsZero()
	ifaceSnap.mu.RUnlock()
	if !expired {
		t.Fatal("ResetCache did not clear interface snapshot cache")
	}
}

func TestCachedHotPathAllocs(t *testing.T) {
	ResetCache()
	// Warm the snapshot once.
	_ = OnInterface("127.0.0.1")
	_ = Local4()

	onAllocs := testing.AllocsPerRun(1000, func() {
		if !OnInterface("127.0.0.1") {
			t.Fatal("expected loopback on interface")
		}
	})
	if onAllocs != 0 {
		t.Fatalf("OnInterface cached allocs = %.2f, want 0", onAllocs)
	}

	l4Allocs := testing.AllocsPerRun(1000, func() {
		_ = Local4()
	})
	if l4Allocs != 0 {
		t.Fatalf("Local4 cached allocs = %.2f, want 0", l4Allocs)
	}
}

func BenchmarkOnInterfaceCached(b *testing.B) {
	ResetCache()
	_ = OnInterface("127.0.0.1")
	b.ReportAllocs()
	for b.Loop() {
		_ = OnInterface("127.0.0.1")
	}
}

func BenchmarkLocal4Cached(b *testing.B) {
	ResetCache()
	_ = Local4()
	b.ReportAllocs()
	for b.Loop() {
		_ = Local4()
	}
}
