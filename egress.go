package namely

import (
	"fmt"
	"net"
	"net/netip"
)

// VerifyEgress checks that the host's route for addr selects expectedInterface.
// It performs no endpoint probe and does not modify the routing table.
func VerifyEgress(addr netip.Addr, expectedInterface string) error {
	if !addr.IsValid() || addr.Zone() != "" {
		return fmt.Errorf("invalid destination address")
	}
	iface, err := net.InterfaceByName(expectedInterface)
	if err != nil {
		return fmt.Errorf("expected interface: %w", err)
	}
	index, err := routeInterface(addr.Unmap())
	if err != nil {
		return fmt.Errorf("route lookup: %w", err)
	}
	if index != iface.Index {
		return fmt.Errorf("route selects interface index %d, expected %d", index, iface.Index)
	}
	return nil
}
