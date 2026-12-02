//go:build !linux

package tunnel

func monotonicMicros() uint64 { return 0 }
