package adapter

import (
	"fmt"
	"net"
	"strings"
	"syscall"
)

func interfaceControl(iface *net.Interface) func(string, string, syscall.RawConn) error {
	return func(network, _ string, raw syscall.RawConn) error {
		level, option := syscall.IPPROTO_IP, syscall.IP_BOUND_IF
		if strings.HasSuffix(network, "6") {
			level, option = syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF
		}
		var optionErr error
		err := raw.Control(func(fd uintptr) {
			optionErr = syscall.SetsockoptInt(int(fd), level, option, iface.Index)
			if optionErr == nil {
				var bound int
				bound, optionErr = syscall.GetsockoptInt(int(fd), level, option)
				if optionErr == nil && bound != iface.Index {
					optionErr = fmt.Errorf("interface binding mismatch: got %d, want %d", bound, iface.Index)
				}
			}
		})
		if err != nil {
			return err
		}
		return optionErr
	}
}
