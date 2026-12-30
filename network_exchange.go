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
	return exchangeNetworkObserved(ctx, network, endpoint, iface, question, nil)
}

func exchangeNetworkObserved(ctx context.Context, network Network, endpoint, iface string, question *dns.Msg, attempt func(string)) (*dns.Msg, bool, error) {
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
	if network.Identity.DNSRecord != nil && network.Identity.GatewayMAC == "" {
		err = VerifyDNSIdentity(ctx, endpoint, iface, *network.Identity.DNSRecord)
	} else {
		err = VerifyNetworkIdentity(ctx, network, iface)
	}
	if err != nil {
		return nil, false, err
	}
	reply, err := adapter.ExchangeObserved(ctx, "udp", endpoint, iface, question, attempt)
	return reply, true, err
}
