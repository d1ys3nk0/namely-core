package namely

import (
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

func TestResolverCachesPositiveUntilTTL(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		reply := dnsutil.SetReply(q)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	r := NewResolver(p, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface, Clock: func() time.Time { return now }})
	for i := 0; i < 2; i++ {
		result, err := r.Resolve(context.Background(), "cache.example.test", dns.TypeA)
		if err != nil || len(result.Addresses) != 1 {
			t.Fatalf("result %v, %v", result, err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("got %d upstream requests, want 1", got)
	}
	now = now.Add(time.Second)
	_, _ = r.Resolve(context.Background(), "cache.example.test", dns.TypeA)
	if got := calls.Load(); got != 2 {
		t.Fatalf("got %d upstream requests after expiry, want 2", got)
	}
}

func TestResolverNegativeExpiryFindsNewRecord(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var exists atomic.Bool
	var calls atomic.Int32
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		reply := dnsutil.SetReply(q)
		if exists.Load() {
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("8.8.4.4")}}}
		} else {
			reply.Rcode = dns.RcodeNameError
			reply.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: 1}, SOA: rdata.SOA{Ns: "ns.example.test.", Mbox: "admin.example.test.", Minttl: 1}}}
		}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	r := NewResolver(p, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface, Clock: func() time.Time { return now }})
	first, err := r.Resolve(context.Background(), "new.example.test", dns.TypeA)
	if err != nil || first.Rcode != dns.RcodeNameError {
		t.Fatalf("first: %+v %v", first, err)
	}
	exists.Store(true)
	cached, err := r.Resolve(context.Background(), "new.example.test", dns.TypeA)
	if err != nil || cached.Rcode != dns.RcodeNameError || calls.Load() != 1 {
		t.Fatalf("cached: %+v %v calls %d", cached, err, calls.Load())
	}
	now = now.Add(time.Second)
	fresh, err := r.Resolve(context.Background(), "new.example.test", dns.TypeA)
	if err != nil || len(fresh.Addresses) != 1 || calls.Load() != 2 {
		t.Fatalf("fresh: %+v %v calls %d", fresh, err, calls.Load())
	}
}
