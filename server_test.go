package namely

import (
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
)

func TestPolicyListenerUsesResolver(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		m := dnsutil.SetReply(q)
		if q.Question[0].Header().Name == "absent.example.test." {
			m.Rcode = dns.RcodeNameError
		}
		m.AuthenticatedData = true
		m.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: 60}, SOA: rdata.SOA{Ns: "ns.example.test.", Mbox: "admin.example.test.", Minttl: 30}}}
		_ = m.Pack()
		_, _ = io.Copy(w, m)
	})}
	go upstream.ListenAndServe()
	defer upstream.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(p, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface, Clock: func() time.Time { return time.Unix(100, 0) }})
	for _, network := range []string{"udp", "tcp"} {
		for _, tc := range []struct {
			name  string
			rcode uint16
		}{{"absent", dns.RcodeNameError}, {"nodata", dns.RcodeSuccess}} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				s, err := ListenResolver(network, "127.0.0.1:0", r)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				name := tc.name + ".example.test."
				reply, err := adapter.Exchange(ctx, network, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA))
				if err != nil {
					t.Fatal(err)
				}
				if !reply.RecursionAvailable || reply.AuthenticatedData || reply.Rcode != tc.rcode || len(reply.Answer) != 0 || len(reply.Ns) != 1 {
					t.Fatalf("unexpected response: %+v", reply)
				}
				soa, ok := reply.Ns[0].(*dns.SOA)
				if !ok {
					t.Fatalf("authority is %T", reply.Ns[0])
				}
				if soa.Hdr.Name != name || soa.Hdr.Class != dns.ClassINET || soa.Hdr.TTL != 1 || soa.SOA.Ns != "." || soa.SOA.Mbox != "." || soa.SOA.Minttl != 1 {
					t.Fatalf("unexpected SOA: %+v", soa)
				}
			})
		}
	}

}

func TestResolverCancellationIsReported(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = NewResolver(p, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface}).Resolve(ctx, "example.test", 1)
	if err != context.DeadlineExceeded {
		t.Fatalf("got %v", err)
	}
}

func TestSimultaneousIndependentListeners(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	profile, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	var servers []*PolicyServer
	for _, ip := range []string{"8.8.8.8", "1.1.1.1"} {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
			m := dnsutil.SetReply(q)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(ip)}}}
			_ = m.Pack()
			_, _ = io.Copy(w, m)
		})}
		go upstream.ListenAndServe()
		t.Cleanup(func() { upstream.Shutdown(context.Background()) })
		r := NewResolver(profile, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
		s, err := ListenResolver("udp", "127.0.0.1:0", r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		servers = append(servers, s)
	}
	for i, want := range []string{"8.8.8.8", "1.1.1.1", "8.8.8.8"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		msg, err := adapter.Exchange(ctx, "udp", servers[i%2].Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "same.example.test.", dns.TypeA))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if len(msg.Answer) != 1 {
			t.Fatalf("answers: %v", msg.Answer)
		}
		a, ok := msg.Answer[0].(*dns.A)
		if !ok || a.A.Addr.String() != want {
			t.Fatalf("answer %v want %s", msg.Answer, want)
		}
	}
}
