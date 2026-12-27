//go:build darwin

package namely

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

func routeInterface(addr netip.Addr) (int, error) {
	family := "-inet"
	if addr.Is6() {
		family = "-inet6"
	}
	out, err := exec.Command("/sbin/route", "-n", "get", family, addr.String()).Output()
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && key == "interface" {
			iface, err := net.InterfaceByName(strings.TrimSpace(value))
			if err != nil {
				return 0, err
			}
			return iface.Index, nil
		}
	}
	return 0, fmt.Errorf("route response lacks interface")
}
