//go:build !linux

package atlas

import "net/netip"

func (*packets) enableGRO()                              {}
func (*packets) readGroup() (int, error)                 { return 0, nil }
func (*packets) writeGroup(int, int, netip.AddrPort) int { return 0 }
