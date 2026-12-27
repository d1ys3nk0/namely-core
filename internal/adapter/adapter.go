package adapter

import (
	"codeberg.org/miekg/dns/rdata"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func Lookup(ctx context.Context, server, name, ifaceName string) (netip.Addr, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("interface %q: %w", ifaceName, err)
	}
	dialer := &net.Dialer{Control: interfaceControl(iface)}
	conn, err := dialer.DialContext(ctx, "udp4", server)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	client := dns.NewClient()
	m := dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA)
	r, _, err := client.ExchangeWithConn(ctx, m, conn)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.Addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no A answer")
}

// Server owns a single loopback proof listener.
type Server struct {
	server  *dns.Server
	address string
	done    chan struct{}
}

func (s *Server) Addr() string { return s.address }
func (s *Server) Close() error {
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

func Listen(network, address, upstream, ifaceName string) (*Server, error) {
	srv := &dns.Server{Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
		m := dnsutil.SetReply(q)
		addr, err := Lookup(ctx, upstream, q.Question[0].Header().Name, ifaceName)
		if err != nil {
			m.Rcode = dns.RcodeServerFailure
		} else {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: addr}}}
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
			return nil, err
		}
		srv.PacketConn = pc
		actual = pc.LocalAddr().String()
	case "tcp":
		ln, err := net.Listen("tcp", address)
		if err != nil {
			return nil, err
		}
		srv.Listener = ln
		srv.Net = "tcp"
		actual = ln.Addr().String()
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	s := &Server{server: srv, address: actual, done: make(chan struct{})}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func(context.Context) { close(ready) }
	go func() { defer close(s.done); _ = srv.ListenAndServe() }()
	select {
	case <-ready:
		return s, nil
	case <-s.done:
		return nil, fmt.Errorf("listener stopped before ready")
	}
}
