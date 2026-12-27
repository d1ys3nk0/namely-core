package namely

import (
	"codeberg.org/miekg/dns"
	"context"
	"fmt"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
	"net"
	"net/netip"
)

// exchangeNetwork returns confirmed=false if identity could not be established.
// Once confirmed, errors and DNS response codes belong to that resolver.
func exchangeNetwork(ctx context.Context, network Network, endpoint, iface string, question *dns.Msg) (*dns.Msg, bool, error) {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, false, err
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return nil, false, err
	}
	resolver, err := netip.ParseAddr(network.Resolver)
	if err != nil || address.Unmap() != resolver.Unmap() {
		return nil, false, fmt.Errorf("endpoint does not match network resolver")
	}
	if err := VerifyNetworkIdentity(ctx, network, iface); err != nil {
		return nil, false, err
	}
	reply, err := adapter.Exchange(ctx, "udp", endpoint, iface, question)
	return reply, true, err
}
