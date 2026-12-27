//go:build !darwin && !linux

package namely

import (
	"fmt"
	"net/netip"
)

func routeInterface(netip.Addr) (int, error) {
	return 0, fmt.Errorf("route verification unsupported on this platform")
}
