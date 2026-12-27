package adapter

import (
	"fmt"
	"net"
	"syscall"
)

func interfaceControl(iface *net.Interface) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var optionErr error
		err := raw.Control(func(fd uintptr) {
			optionErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, iface.Index)
			if optionErr == nil {
				var bound int
				bound, optionErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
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
