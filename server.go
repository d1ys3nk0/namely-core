package namely

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

// PolicyServer serves one transport using an independent or shared Resolver.
type PolicyServer struct {
	server  *dns.Server
	address string
	done    chan struct{}
	cancel  context.CancelFunc
}

func (s *PolicyServer) Addr() string { return s.address }
func (s *PolicyServer) Close() error {
	s.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s.server.Shutdown(ctx)
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ListenResolver starts a UDP or TCP listener backed by r. It does not change system DNS.
func ListenResolver(network, address string, r *Resolver) (*PolicyServer, error) {
	if r == nil {
		return nil, fmt.Errorf("nil resolver")
	}
	serverCtx, stop := context.WithCancel(context.Background())
	srv := &dns.Server{Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
		call, cancel := context.WithCancel(ctx)
		defer cancel()
		stopCall := context.AfterFunc(serverCtx, cancel)
		defer stopCall()
		m := dnsutil.SetReply(q)
		m.RecursionAvailable = true
		if len(q.Question) != 1 || q.Question[0].Header().Class != dns.ClassINET {
			m.Rcode = dns.RcodeFormatError
		} else {
			h := q.Question[0].Header()
			result, err := r.Resolve(call, h.Name, dns.RRToType(q.Question[0]))
			if err != nil {
				m.Rcode = dns.RcodeServerFailure
			} else {
				m.Rcode = result.Rcode
				// The authority belongs to the original name, not a rewritten upstream zone.
				if result.HasNegativeTTL && (result.Rcode == dns.RcodeNameError || result.Rcode == dns.RcodeSuccess && len(result.Addresses) == 0) {
					ttl := uint32(result.NegativeTTL / time.Second)
					m.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: h.Name, Class: dns.ClassINET, TTL: ttl}, SOA: rdata.SOA{Ns: ".", Mbox: ".", Minttl: ttl}}}
				}
				ttl := uint32(result.TTL / time.Second)
				for _, a := range result.Addresses {
					hdr := dns.Header{Name: h.Name, Class: dns.ClassINET, TTL: ttl}
					if a.Is4() {
						m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: rdata.A{Addr: a}})
					} else {
						m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: a}})
					}
				}
			}
		}
		if m.Pack() == nil {
			_, _ = io.Copy(w, m)
		}
	})}
	var actual string
	switch network {
	case "udp":
		pc, err := net.ListenPacket("udp", address)
		if err != nil {
			stop()
			return nil, err
		}
		srv.PacketConn = pc
		actual = pc.LocalAddr().String()
	case "tcp":
		ln, err := net.Listen("tcp", address)
		if err != nil {
			stop()
			return nil, err
		}
		srv.Listener = ln
		srv.Net = "tcp"
		actual = ln.Addr().String()
	default:
		stop()
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	s := &PolicyServer{server: srv, address: actual, done: make(chan struct{}), cancel: stop}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func(context.Context) { close(ready) }
	go func() { defer close(s.done); _ = srv.ListenAndServe() }()
	select {
	case <-ready:
		return s, nil
	case <-s.done:
		stop()
		return nil, fmt.Errorf("listener stopped before ready")
	}
}
