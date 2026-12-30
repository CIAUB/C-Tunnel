//go:build !linux

package fleetupdate

func freeDiskBytes(_ string) uint64 { return 0 }
