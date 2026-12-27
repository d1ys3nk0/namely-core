package namely

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
)

// VerifyDNSIdentity queries the control record directly over iface. endpoint is
// a literal resolver address with port; no service name is sent by this check.
func VerifyDNSIdentity(ctx context.Context, endpoint, iface string, identity DNSRecord) error {
	expected, err := netip.ParseAddr(identity.Value)
	if err != nil || expected.Zone() != "" || !validDomain(identity.Name, false) {
		return fmt.Errorf("invalid DNS identity")
	}
	expected = expected.Unmap()
	typ := dns.TypeA
	if expected.Is6() {
		typ = dns.TypeAAAA
	}
	name := strings.TrimSuffix(identity.Name, ".") + "."
	q := dnsutil.SetQuestion(new(dns.Msg), name, typ)
	reply, err := adapter.Exchange(ctx, "udp", endpoint, iface, q)
	if err != nil {
		return fmt.Errorf("identity query: %w", err)
	}
	if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
		return fmt.Errorf("identity record absent")
	}
	for _, rr := range reply.Answer {
		if !strings.EqualFold(rr.Header().Name, name) || rr.Header().Class != dns.ClassINET {
			return fmt.Errorf("unexpected identity answer")
		}
		var address netip.Addr
		switch a := rr.(type) {
		case *dns.A:
			if typ != dns.TypeA {
				return fmt.Errorf("unexpected identity record type")
			}
			address = a.A.Addr
		case *dns.AAAA:
			if typ != dns.TypeAAAA {
				return fmt.Errorf("unexpected identity record type")
			}
			address = a.AAAA.Addr
		default:
			return fmt.Errorf("unexpected identity record type")
		}
		if address.Unmap() != expected {
			return fmt.Errorf("identity record mismatch")
		}
	}
	return nil
}

// VerifyNetworkIdentity verifies exactly one configured identity on iface.
// A failure means the network is ineligible for private discovery.
func VerifyNetworkIdentity(ctx context.Context, network Network, iface string) error {
	if (network.Identity.GatewayMAC == "") == (network.Identity.DNSRecord == nil) {
		return fmt.Errorf("exactly one identity is required")
	}
	if network.Identity.DNSRecord != nil {
		resolver, err := netip.ParseAddr(network.Resolver)
		if err != nil || resolver.Zone() != "" {
			return fmt.Errorf("identity resolver must be a literal IP")
		}
		return VerifyDNSIdentity(ctx, net.JoinHostPort(resolver.String(), "53"), iface, *network.Identity.DNSRecord)
	}
	want, err := net.ParseMAC(network.Identity.GatewayMAC)
	if err != nil || len(want) != 6 {
		return fmt.Errorf("invalid gateway MAC")
	}
	got, err := gatewayHardwareAddress(ctx, iface)
	if err != nil {
		return fmt.Errorf("gateway identity: %w", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("gateway identity mismatch")
	}
	return nil
}
