package adapter

import (
	"net"
	"syscall"
)

func interfaceControl(iface *net.Interface) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var optionErr error
		err := raw.Control(func(fd uintptr) {
			optionErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface.Name)
		})
		if err != nil {
			return err
		}
		return optionErr
	}
}
