package namely

import (
	"context"
	"io"
	"net"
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
		m.Rcode = dns.RcodeNameError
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
	r := NewResolver(p, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			s, err := ListenResolver(network, "127.0.0.1:0", r)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			reply, err := adapter.Exchange(ctx, network, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "absent.example.test.", dns.TypeA))
			if err != nil {
				t.Fatal(err)
			}
			if !reply.RecursionAvailable {
				t.Fatal("recursive resolution not advertised")
			}
			if reply.AuthenticatedData || len(reply.Ns) != 1 {
				t.Fatalf("AD=%v authority=%v", reply.AuthenticatedData, reply.Ns)
			}
			if reply.Rcode != dns.RcodeNameError {
				t.Fatalf("rcode=%d", reply.Rcode)
			}
		})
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
