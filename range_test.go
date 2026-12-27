package namely

import (
	"net/netip"
	"testing"
)

func TestAddressInNetworkRanges(t *testing.T) {
	network := Network{CIDRs: []string{"192.0.2.0/24", "2001:db8::/32"}}
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"192.0.2.42", true}, {"192.0.3.1", false},
		{"2001:db8::42", true}, {"2001:db9::1", false},
	} {
		if got := AddressInNetwork(network, netip.MustParseAddr(tc.address)); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.address, got, tc.want)
		}
	}
}
