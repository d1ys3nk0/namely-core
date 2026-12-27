//go:build darwin

package namely

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

var gatewayHardwareAddress = darwinGatewayHardwareAddress

var gatewayCommand = func(ctx context.Context, path string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, path, args...).Output()
}

func darwinGatewayHardwareAddress(ctx context.Context, iface string) (net.HardwareAddr, error) {
	if _, err := net.InterfaceByName(iface); err != nil {
		return nil, err
	}
	out, err := gatewayCommand(ctx, "/sbin/route", "-n", "get", "-inet", "-ifscope", iface, "default")
	if err != nil {
		return nil, err
	}
	var gateway, selected string
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch key {
		case "gateway":
			gateway = strings.TrimSpace(value)
		case "interface":
			selected = strings.TrimSpace(value)
		}
	}
	ip, err := netip.ParseAddr(gateway)
	if err != nil || !ip.Is4() || selected != iface {
		return nil, fmt.Errorf("no scoped IPv4 gateway on interface")
	}
	out, err = gatewayCommand(ctx, "/usr/sbin/arp", "-n", "-i", iface, ip.String())
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(out))
	for i, field := range fields {
		if field != "at" || i+1 >= len(fields) {
			continue
		}
		parts := strings.Split(fields[i+1], ":")
		if len(parts) != 6 {
			break
		}
		for j, p := range parts {
			if len(p) == 1 {
				parts[j] = "0" + p
			}
		}
		return net.ParseMAC(strings.Join(parts, ":"))
	}
	return nil, fmt.Errorf("gateway MAC unavailable in neighbor cache")
}
