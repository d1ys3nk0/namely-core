//go:build linux

package namely

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
)

func routeInterface(addr netip.Addr) (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, err
	}
	dst := addr.AsSlice()
	// nlmsghdr, rtmsg and RTA_DST attribute, all aligned to four bytes.
	size := 16 + 12 + 4 + len(dst)
	msg := make([]byte, size)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(size))
	binary.NativeEndian.PutUint16(msg[4:6], syscall.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(msg[6:8], syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(msg[8:12], 1)
	if addr.Is4() {
		msg[16] = syscall.AF_INET
		msg[17] = 32
	} else {
		msg[16] = syscall.AF_INET6
		msg[17] = 128
	}
	binary.NativeEndian.PutUint16(msg[28:30], uint16(4+len(dst)))
	binary.NativeEndian.PutUint16(msg[30:32], syscall.RTA_DST)
	copy(msg[32:], dst)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, err
	}
	buf := make([]byte, 65536)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return 0, err
	}
	messages, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return 0, err
	}
	for _, m := range messages {
		if m.Header.Seq != 1 {
			continue
		}
		if m.Header.Type == syscall.NLMSG_ERROR {
			if len(m.Data) < 4 {
				return 0, fmt.Errorf("short netlink error")
			}
			code := int32(binary.NativeEndian.Uint32(m.Data[:4]))
			if code != 0 {
				return 0, syscall.Errno(-code)
			}
			continue
		}
		if m.Header.Type != syscall.RTM_NEWROUTE || len(m.Data) < 12 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return 0, err
		}
		for _, attr := range attrs {
			if attr.Attr.Type == syscall.RTA_OIF && len(attr.Value) >= 4 {
				return int(binary.NativeEndian.Uint32(attr.Value[:4])), nil
			}
		}
	}
	return 0, fmt.Errorf("route response lacks output interface")
}
