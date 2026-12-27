//go:build !darwin && !linux

package adapter

import (
	"fmt"
	"net"
	"syscall"
)

func interfaceControl(_ *net.Interface) func(string, string, syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return fmt.Errorf("interface binding unsupported on this platform")
	}
}
