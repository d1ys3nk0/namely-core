package namely

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
)

// ResolveOptions supplies transient runtime facts. Empty Interfaces discovers host interfaces.
// Endpoint overrides are useful for embedded deployments and local fixtures; their IPs must match the profile.
type ResolveOptions struct {
	Interfaces       []string
	NetworkEndpoints map[string]string
	PublicEndpoint   string
	PublicInterface  string
	PublicBootstrap  string
	Roots            *x509.CertPool
	Timeout          time.Duration
}

// Resolution contains the response code and addresses under the original canonical name.
type Resolution struct {
	Name      string
	Rcode     uint16
	Addresses []netip.Addr
}

// Resolve selects one configured route and resolves an A or AAAA question.
func Resolve(ctx context.Context, p Profile, name string, qtype uint16, opts ResolveOptions) (Resolution, error) {
	candidates, err := p.MatchRoute(name)
	if err != nil {
		return Resolution{}, err
	}
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		return Resolution{}, fmt.Errorf("unsupported question type")
	}
	name = canonical(name)
	result := Resolution{Name: name, Rcode: dns.RcodeServerFailure}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	interfaces := opts.Interfaces
	if interfaces == nil {
		all, e := net.Interfaces()
		if e != nil {
			return result, e
		}
		for _, i := range all {
			if i.Flags&net.FlagUp != 0 {
				interfaces = append(interfaces, i.Name)
			}
		}
	}
	for _, c := range candidates {
		var n Network
		for _, x := range p.Networks {
			if x.Name == c.Network {
				n = x
				break
			}
		}
		addr, e := netip.ParseAddr(n.Resolver)
		if e != nil {
			return result, fmt.Errorf("network %q resolver must be a literal IP", n.Name)
		}
		endpoint := net.JoinHostPort(addr.String(), "53")
		if v := opts.NetworkEndpoints[n.Name]; v != "" {
			endpoint = v
		}
		for _, iface := range interfaces {
			query := dnsutil.SetQuestion(new(dns.Msg), c.Target+".", qtype)
			call, cancel := context.WithTimeout(ctx, timeout)
			reply, confirmed, e := exchangeNetwork(call, n, endpoint, iface, query)
			cancel()
			if !confirmed {
				if ctx.Err() != nil {
					return result, ctx.Err()
				}
				continue
			}
			if e != nil || reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
				return result, nil
			}
			if reply.Rcode == dns.RcodeNameError {
				break
			}
			addresses, e := privateAddresses(reply, n, iface, qtype)
			if e != nil {
				return result, nil
			}
			result.Rcode = dns.RcodeSuccess
			result.Addresses = addresses
			return result, nil
		}
	}
	query := dnsutil.SetQuestion(new(dns.Msg), name+".", qtype)
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var reply *dns.Msg
	if strings.HasPrefix(p.Resolver, "https://") {
		bootstrap := opts.PublicBootstrap
		if bootstrap == "" {
			u, _ := url.Parse(p.Resolver)
			ip, e := netip.ParseAddr(u.Hostname())
			if e != nil {
				return result, fmt.Errorf("public DoH bootstrap required")
			}
			port := u.Port()
			if port == "" {
				port = "443"
			}
			bootstrap = net.JoinHostPort(ip.String(), port)
		}
		d, e := adapter.NewDoH(p.Resolver, bootstrap, opts.Roots)
		if e != nil {
			return result, e
		}
		defer d.Close()
		reply, err = d.Exchange(call, query)
	} else {
		ip, _ := netip.ParseAddr(p.Resolver)
		endpoint := net.JoinHostPort(ip.String(), "53")
		if opts.PublicEndpoint != "" {
			endpoint = opts.PublicEndpoint
			h, _, e := net.SplitHostPort(endpoint)
			if e != nil || net.ParseIP(h) == nil || !net.ParseIP(h).Equal(net.ParseIP(p.Resolver)) {
				return result, fmt.Errorf("public endpoint does not match resolver")
			}
		}
		iface := opts.PublicInterface
		if iface == "" {
			idx, e := routeInterface(ip)
			if e != nil {
				return result, nil
			}
			i, e := net.InterfaceByIndex(idx)
			if e != nil {
				return result, nil
			}
			iface = i.Name
		}
		reply, err = adapter.Exchange(call, "udp", endpoint, iface, query)
	}
	if err != nil {
		return result, nil
	}
	result.Rcode = reply.Rcode
	if reply.Rcode == dns.RcodeSuccess {
		result.Addresses, err = answerAddresses(reply, qtype)
		if err != nil {
			result.Rcode = dns.RcodeServerFailure
			result.Addresses = nil
		}
	}
	return result, nil
}

func answerAddresses(reply *dns.Msg, qtype uint16) ([]netip.Addr, error) {
	var addresses []netip.Addr
	for _, rr := range reply.Answer {
		switch a := rr.(type) {
		case *dns.A:
			if qtype != dns.TypeA {
				return nil, fmt.Errorf("unexpected answer")
			}
			addresses = append(addresses, a.A.Addr)
		case *dns.AAAA:
			if qtype != dns.TypeAAAA {
				return nil, fmt.Errorf("unexpected answer")
			}
			addresses = append(addresses, a.AAAA.Addr)
		default:
			return nil, fmt.Errorf("unsupported answer")
		}
	}
	return addresses, nil
}
func privateAddresses(reply *dns.Msg, n Network, iface string, qtype uint16) ([]netip.Addr, error) {
	addresses, err := answerAddresses(reply, qtype)
	if err != nil {
		return nil, err
	}
	for _, addr := range addresses {
		if !AddressInNetwork(n, addr) {
			return nil, fmt.Errorf("address outside network")
		}
		if err := VerifyEgress(addr, iface); err != nil {
			return nil, err
		}
	}
	return addresses, nil
}
