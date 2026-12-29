package pathctl

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestSlowStartGrowsAndCutsOnQueue(t *testing.T) {
	st := newCtlState(4096)
	now := time.Now()
	w0 := st.w
	// Clear path grows during slow start.
	for i := 0; i < 8; i++ {
		now = now.Add(25 * time.Millisecond)
		st.decide(ctlInput{now: now, dt: 25 * time.Millisecond, sample: true, srtt: 30 * time.Millisecond, cur: 30 * time.Millisecond, base: 30 * time.Millisecond})
	}
	if st.w <= w0 {
		t.Fatalf("window did not grow in slow start: %v <= %v", st.w, w0)
	}
	beforeCut := st.w
	// Spike RTT past base + slack (30ms + 25ms = 55ms).
	now = now.Add(25 * time.Millisecond)
	st.decide(ctlInput{now: now, dt: 25 * time.Millisecond, sample: true, srtt: 95 * time.Millisecond, cur: 95 * time.Millisecond, base: 30 * time.Millisecond})
	if st.slow {
		t.Fatal("expected slow start to exit on queuing delay")
	}
	if st.w >= beforeCut || st.cuts != 1 {
		t.Fatalf("expected cut: before=%v after=%v cuts=%d", beforeCut, st.w, st.cuts)
	}
}

func TestLocalOverflowCutsOnlyPastShareThreshold(t *testing.T) {
	st := newCtlState(4096)
	now := time.Now()
	st.restartSpan(ctlInput{now: now, tx: 0, sent: 0})
	// 2 drops in 1000 is below txErrsCut (3).
	if st.overflow(ctlInput{now: now.Add(50 * time.Millisecond), tx: 2, sent: 1000}) {
		t.Fatal("2 drops should not trigger overflow")
	}
	// 3 drops in 10000 is 0.03%, below 1% threshold.
	if st.overflow(ctlInput{now: now.Add(50 * time.Millisecond), tx: 3, sent: 10000}) {
		t.Fatal("0.03% drops should not trigger overflow")
	}
	// 5 drops in 200 is ~2.4%, must trigger overflow.
	if !st.overflow(ctlInput{now: now.Add(50 * time.Millisecond), tx: 5, sent: 200}) {
		t.Fatal("2.4% drops must trigger overflow")
	}
}

func TestBatchingHysteresis(t *testing.T) {
	tick := 10 * time.Millisecond
	if batchingFor(true, false, 0, tick) {
		t.Fatal("no sample must disable batching")
	}
	if batchingFor(true, true, 4*time.Millisecond, tick) {
		t.Fatal("short LAN base RTT must disable batching")
	}
	if !batchingFor(false, true, 12*time.Millisecond, tick) {
		t.Fatal("WAN base RTT >= tick must enable batching")
	}
	// Hysteresis zone (5ms..10ms) keeps previous state.
	if !batchingFor(true, true, 7*time.Millisecond, tick) {
		t.Fatal("hysteresis did not preserve true")
	}
	if batchingFor(false, true, 7*time.Millisecond, tick) {
		t.Fatal("hysteresis did not preserve false")
	}
}

func TestReceiveBatchingRequiresSustainedLoad(t *testing.T) {
	var load receiveBatching
	var received uint64
	for _, tt := range []struct {
		name    string
		bytes   uint64
		elapsed time.Duration
		batch   bool
	}{
		{"sparse traffic", 1200, 25 * time.Millisecond, false},
		{"single burst", 40_000, 25 * time.Millisecond, false},
		{"idle after burst", 0, 25 * time.Millisecond, false},
		{"first sustained sample", 40_000, 25 * time.Millisecond, false},
		{"delayed sample below threshold", 40_000, 50 * time.Millisecond, false},
		{"first full-rate sample", 40_000, 25 * time.Millisecond, false},
		{"second full-rate sample", 40_000, 25 * time.Millisecond, true},
		{"within hysteresis band", 20_000, 25 * time.Millisecond, true},
		{"return to sparse traffic", 1200, 25 * time.Millisecond, false},
	} {
		received += tt.bytes
		if got := load.update(received, tt.elapsed); got != tt.batch {
			t.Fatalf("%s: batching = %v, want %v", tt.name, got, tt.batch)
		}
	}
}

type fakeSession struct {
	srtt       int32
	snd, rcv   int
	writeDelay bool
}

func (f *fakeSession) GetSRTT() int32         { return f.srtt }
func (f *fakeSession) SetWindowSize(s, r int) { f.snd, f.rcv = s, r }
func (f *fakeSession) SetACKNoDelay(bool)     {}
func (f *fakeSession) SetWriteDelay(d bool)   { f.writeDelay = d }

func TestControllerHoldsWindowWhileIdle(t *testing.T) {
	s := &fakeSession{srtt: 20}
	ctl := New(Config{
		Ceiling:      1024,
		Rcv:          1024,
		Tick:         10 * time.Millisecond,
		WantBatching: true,
		Active:       func() bool { return false },
		Sessions:     func() ([]Session, uint64, uint64) { return []Session{s}, 0, 0 },
	})
	done := make(chan struct{})
	go ctl.Run(done)
	time.Sleep(100 * time.Millisecond)
	close(done)
	if got := ctl.Window(); got != startWindow {
		t.Fatalf("idle window grew from %d to %d", startWindow, got)
	}
	if s.writeDelay {
		t.Fatal("expected WriteDelay to remain disabled")
	}
}

func TestControllerSlowsTickWhileIdleAndResumesImmediately(t *testing.T) {
	t.Run("inactive callback", func(t *testing.T) {
		var active atomic.Bool
		var activeChecks atomic.Int64
		s := &fakeSession{srtt: 20}
		ctl := New(Config{
			Ceiling:      1024,
			Rcv:          1024,
			Tick:         10 * time.Millisecond,
			WantBatching: true,
			Active: func() bool {
				activeChecks.Add(1)
				return active.Load()
			},
			Sessions: func() ([]Session, uint64, uint64) {
				return []Session{s}, 0, 0
			},
		})
		done := make(chan struct{})
		go ctl.Run(done)
		defer close(done)

		// At idleTick (250ms), 600ms produces ~2 wakeups (vs ~24 at ctlTick 25ms).
		time.Sleep(600 * time.Millisecond)
		idleChecks := activeChecks.Load()
		if idleChecks > 4 {
			t.Fatalf("idle wakeup count = %d in 600ms, want <= 4 (idleTick=%v)", idleChecks, idleTick)
		}
		if got := ctl.Window(); got != startWindow {
			t.Fatalf("window changed while inactive: %d != %d", got, startWindow)
		}

		// Resume activity and verify adaptation + fast tick cadence resume promptly.
		activeChecks.Store(0)
		active.Store(true)
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) && ctl.Window() == startWindow {
			time.Sleep(5 * time.Millisecond)
		}
		if got := ctl.Window(); got <= startWindow {
			t.Fatalf("window did not adapt after resuming active: %d <= %d", got, startWindow)
		}
		// Immediately after waking, verify dt was clamped to ctlTick (no 250ms spike jump).
		// With startWindow=64 and rttSpan=100ms, a clamped 25ms tick gives 80; allow a few fast ticks.
		firstWindow := ctl.Window()
		if firstWindow > startWindow*2 {
			t.Fatalf("window jumped abnormally after idle wakeup: %d (start=%d)", firstWindow, startWindow)
		}

		activeChecks.Store(0)
		time.Sleep(200 * time.Millisecond)
		resumedChecks := activeChecks.Load()
		if resumedChecks < 5 {
			t.Fatalf("active wakeup count = %d in 200ms after resuming, want >= 5 (ctlTick=%v)", resumedChecks, ctlTick)
		}
	})

	t.Run("no sessions", func(t *testing.T) {
		var hasSession atomic.Bool
		var sessionChecks atomic.Int64
		s := &fakeSession{srtt: 20}
		ctl := New(Config{
			Ceiling:      1024,
			Rcv:          1024,
			Tick:         10 * time.Millisecond,
			WantBatching: true,
			Sessions: func() ([]Session, uint64, uint64) {
				sessionChecks.Add(1)
				if !hasSession.Load() {
					return nil, 0, 0
				}
				return []Session{s}, 0, 0
			},
		})
		done := make(chan struct{})
		go ctl.Run(done)
		defer close(done)

		// First tick enters idle at 25ms, then wakes every idleTick (250ms).
		time.Sleep(600 * time.Millisecond)
		idleChecks := sessionChecks.Load()
		if idleChecks > 5 {
			t.Fatalf("empty-session wakeup count = %d in 600ms, want <= 5 (idleTick=%v)", idleChecks, idleTick)
		}

		hasSession.Store(true)
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) && ctl.Window() == startWindow {
			time.Sleep(5 * time.Millisecond)
		}
		if got := ctl.Window(); got <= startWindow {
			t.Fatalf("window did not adapt after session appeared: %d <= %d", got, startWindow)
		}

		sessionChecks.Store(0)
		time.Sleep(200 * time.Millisecond)
		resumedChecks := sessionChecks.Load()
		if resumedChecks < 5 {
			t.Fatalf("active wakeup count = %d in 200ms after session appeared, want >= 5 (ctlTick=%v)", resumedChecks, ctlTick)
		}
	})
}
