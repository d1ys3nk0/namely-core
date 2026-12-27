//go:build darwin

package namely

import (
	"context"
	"fmt"
	"reflect"
	"testing"
)

func TestDarwinGatewayUsesScopedRouteAndNeighbor(t *testing.T) {
	old := gatewayCommand
	defer func() { gatewayCommand = old }()
	var calls [][]string
	gatewayCommand = func(_ context.Context, path string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{path}, args...))
		if path == "/sbin/route" {
			return []byte("   route to: default\ndestination: default\n    gateway: 192.0.2.1\n  interface: lo0\n"), nil
		}
		return []byte("? (192.0.2.1) at 2:0:0:0:0:1 on lo0 ifscope [ethernet]\n"), nil
	}
	n := Network{Identity: Identity{GatewayMAC: "02:00:00:00:00:01"}}
	if err := VerifyNetworkIdentity(context.Background(), n, "lo0"); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"/sbin/route", "-n", "get", "-inet", "-ifscope", "lo0", "default"}, {"/usr/sbin/arp", "-n", "-i", "lo0", "192.0.2.1"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands = %v", calls)
	}
	gatewayCommand = func(_ context.Context, path string, args ...string) ([]byte, error) {
		if path == "/sbin/route" {
			return []byte("gateway: 192.0.2.1\ninterface: utun9\n"), nil
		}
		return nil, fmt.Errorf("unexpected neighbor lookup")
	}
	if err := VerifyNetworkIdentity(context.Background(), n, "lo0"); err == nil {
		t.Fatal("gateway on another interface accepted")
	}
	gatewayCommand = func(_ context.Context, path string, args ...string) ([]byte, error) {
		if path == "/sbin/route" {
			return []byte("gateway: 192.0.2.1\ninterface: lo0\n"), nil
		}
		return []byte("? (192.0.2.1) at (incomplete) on lo0\n"), nil
	}
	if err := VerifyNetworkIdentity(context.Background(), n, "lo0"); err == nil {
		t.Fatal("empty neighbor cache accepted")
	}
}
