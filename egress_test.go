package namely

import (
	"net"
	"net/netip"
	"runtime"
	"testing"
)

func TestVerifyEgressRejectsUnknownInterface(t *testing.T) {
	if err := VerifyEgress(netip.MustParseAddr("127.0.0.1"), "namely-no-such-interface"); err == nil {
		t.Fatal("unknown interface must not be accepted")
	}
}

func TestVerifyEgressLoopback(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if runtime.GOOS == "linux" {
		iface, err = net.InterfaceByName("lo")
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"127.0.0.1", "::1"} {
		if err := VerifyEgress(netip.MustParseAddr(address), iface.Name); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}
