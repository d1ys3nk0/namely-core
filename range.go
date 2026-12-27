package namely

import "net/netip"

// AddressInNetwork reports whether addr is in a network's configured CIDRs.
// Invalid CIDRs fail closed, including when another CIDR matches.
func AddressInNetwork(network Network, addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	match := false
	for _, cidr := range network.CIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return false
		}
		if prefix.Contains(addr) {
			match = true
		}
	}
	return match
}
