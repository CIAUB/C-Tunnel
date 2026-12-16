package catalog

// Available describes new selections. Stored tunnels may use retired methods.
func (m MethodSpec) Available(reverse bool) bool {
	if m.Legacy {
		return false
	}
	if reverse {
		return m.L4() || m.Crypt() || m.SupportsFRP
	}
	return !m.L4()
}

// LegacyDirectL4 includes the optional zero-interface form of TUN transports.
// Native L4 links without either direction flag have always defaulted to Reverse.
func (tc TunnelConfig) LegacyDirectL4() bool {
	if IsL4(tc.Method) {
		return tc.DirectL4
	}
	return !tc.Reverse && tc.InterfaceLess()
}
