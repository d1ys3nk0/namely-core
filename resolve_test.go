package namely

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

func TestResolveUnmatchedGoesDirectlyPublic(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries := make(chan string, 1)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		queries <- q.Question[0].Header().Name
		r := dnsutil.SetReply(q)
		r.Rcode = dns.RcodeNameError
		_ = r.Pack()
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := Resolve(ctx, p, "Absent.Example.Test", 1, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
	if err != nil {
		t.Fatal(err)
	}
	if result.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %d", result.Rcode)
	}
	if got := <-queries; got != "absent.example.test." {
		t.Fatalf("query %s", got)
	}
}

func TestResolveOrderedNetworks(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	cases := []struct {
		name, route, first, second, want string
		code                             uint16
	}{
		{"second only", "second: '*.two.test'", "ok", "ok", "second:control.test.,second:app.two.test.", dns.RcodeSuccess},
		{"alias nxdomain public", "first: '*.one.test'", "aliasnx", "ok", "first:control.test.,first:app.one.test.,public:app.example.test.", dns.RcodeNameError},
		{"followup nxdomain public", "first: '*.one.test'", "follow_nx", "ok", "first:control.test.,first:app.one.test.,first:missing.test.,public:app.example.test.", dns.RcodeNameError},
		{"alias nxdomain advances", "first: '*.one.test', second: '*.two.test'", "aliasnx", "ok", "first:control.test.,first:app.one.test.,second:control.test.,second:app.two.test.", dns.RcodeSuccess},
		{"followup nxdomain advances", "first: '*.one.test', second: '*.two.test'", "follow_nx", "ok", "first:control.test.,first:app.one.test.,first:missing.test.,second:control.test.,second:app.two.test.", dns.RcodeSuccess},
		{"nxdomain advances", "first: '*.one.test', second: '*.two.test'", "nxdomain", "ok", "first:control.test.,first:app.one.test.,second:control.test.,second:app.two.test.", dns.RcodeSuccess},
		{"exhausted uses canonical public", "first: '*.one.test', second: '*.two.test'", "nxdomain", "nxdomain", "first:control.test.,first:app.one.test.,second:control.test.,second:app.two.test.,public:app.example.test.", dns.RcodeNameError},
		{"nodata stops", "first: '*.one.test', second: '*.two.test'", "nodata", "ok", "first:control.test.,first:app.one.test.", dns.RcodeSuccess},
		{"servfail stops", "first: '*.one.test', second: '*.two.test'", "servfail", "ok", "first:control.test.,first:app.one.test.", dns.RcodeServerFailure},
		{"timeout stops", "first: '*.one.test', second: '*.two.test'", "timeout", "ok", "first:control.test.,first:app.one.test.", dns.RcodeServerFailure},
		{"outside range stops", "first: '*.one.test', second: '*.two.test'", "outside", "ok", "first:control.test.,first:app.one.test.", dns.RcodeServerFailure},
		{"wrong route stops", "first: '*.one.test', second: '*.two.test'", "wrongroute", "ok", "first:control.test.,first:app.one.test.", dns.RcodeServerFailure},
		{"unavailable skips", "first: '*.one.test', second: '*.two.test'", "unavailable", "ok", "first:control.test.,second:control.test.,second:app.two.test.", dns.RcodeSuccess},
		{"empty mapping shadows wildcard", "", "ok", "ok", "public:app.example.test.", dns.RcodeNameError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var trace []string
			start := func(label, behavior string) string {
				pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
					name := q.Question[0].Header().Name
					mu.Lock()
					trace = append(trace, label+":"+name)
					mu.Unlock()
					r := dnsutil.SetReply(q)
					if name == "control.test." {
						if behavior == "unavailable" {
							r.Rcode = dns.RcodeNameError
						} else {
							r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.7")}}}
						}
					} else {
						switch behavior {
						case "aliasnx":
							r.Rcode = dns.RcodeNameError
							r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, CNAME: rdata.CNAME{Target: "missing.test."}}}
						case "follow_nx":
							if name == "missing.test." {
								r.Rcode = dns.RcodeNameError
							} else {
								r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, CNAME: rdata.CNAME{Target: "missing.test."}}}
							}

						case "nxdomain":
							r.Rcode = dns.RcodeNameError
						case "servfail":
							r.Rcode = dns.RcodeServerFailure
						case "timeout":
							return
						case "nodata":
						default:
							address := "127.0.0.1"
							if behavior == "outside" {
								address = "10.0.0.1"
							}
							if behavior == "wrongroute" {
								address = "192.0.2.1"
							}
							r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr(address)}}}
						}
					}
					_ = r.Pack()
					_, _ = io.Copy(w, r)
				})}
				go srv.ListenAndServe()
				t.Cleanup(func() { srv.Shutdown(context.Background()) })
				return pc.LocalAddr().String()
			}
			first := start("first", tc.first)
			second := start("second", tc.second)
			public := start("public", "nxdomain")
			source := fmt.Sprintf("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: first\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8, 192.0.2.0/24]\n  - name: second\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {%s}\n  - domain: '*.example.test'\n    via: {first: '*.late.test'}\n", tc.route)
			p, err := ParseProfile(strings.NewReader(source))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got, err := Resolve(ctx, p, "App.Example.Test.", dns.TypeA, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": first, "second": second}, PublicEndpoint: public, PublicInterface: iface, Timeout: 100 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			if got.Name != "app.example.test" || got.Rcode != tc.code {
				t.Fatalf("result %+v", got)
			}
			mu.Lock()
			actual := strings.Join(trace, ",")
			mu.Unlock()
			if actual != tc.want {
				t.Fatalf("trace %s, want %s", actual, tc.want)
			}
			if tc.code == dns.RcodeSuccess && tc.second != "nodata" && tc.first != "nodata" && len(got.Addresses) != 1 {
				t.Fatalf("addresses %v", got.Addresses)
			}
		})
	}
}

func TestResolvePublicDoH(t *testing.T) {
	queries := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		q := &dns.Msg{Data: append(make([]byte, 2), wire...)}
		if err = q.Unpack(); err != nil {
			t.Error(err)
			return
		}
		queries <- q.Question[0].Header().Name
		reply := dnsutil.SetReply(q)
		reply.Rcode = dns.RcodeNameError
		if err = reply.Pack(); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply.Data[2:])
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: " + srv.URL + "/dns-query\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(context.Background(), p, "App.Example.Test", dns.TypeA, ResolveOptions{PublicBootstrap: srv.Listener.Addr().String(), Roots: roots})
	if err != nil || got.Rcode != dns.RcodeNameError {
		t.Fatalf("result %+v, %v", got, err)
	}
	if q := <-queries; q != "app.example.test." {
		t.Fatalf("query %q", q)
	}
}

func TestDNSIdentityUsesOnlyResolverRouteInterface(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("route lookup unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	got, err := identityInterfaces(Network{Identity: Identity{DNSRecord: &DNSRecord{}}}, netip.MustParseAddr("127.0.0.1"), []string{"namely-no-such-interface", iface})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != iface {
		t.Fatalf("interfaces %v", got)
	}
	discovered, err := candidateInterfaces()
	if err != nil {
		t.Fatal(err)
	}
	got, err = identityInterfaces(Network{Identity: Identity{DNSRecord: &DNSRecord{}}}, netip.MustParseAddr("127.0.0.1"), discovered)
	if err != nil || len(got) != 1 || got[0] != iface {
		t.Fatalf("discovered %v, %v", got, err)
	}
}

func TestStoppedApplicationDoesNotChangeResolution(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	app, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var queries []string
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		mu.Lock()
		queries = append(queries, name)
		mu.Unlock()
		address := "127.0.0.1"
		if name == "control.test." {
			address = "127.0.0.7"
		}
		reply := dnsutil.SetReply(q)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr(address)}}}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: local\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {local: '*.private.test'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	opts := ResolveOptions{NetworkEndpoints: map[string]string{"local": pc.LocalAddr().String()}, Timeout: time.Second}
	before, err := Resolve(context.Background(), p, "app.example.test", dns.TypeA, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err = app.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := Resolve(context.Background(), p, "app.example.test", dns.TypeA, opts)
	if err != nil {
		t.Fatal(err)
	}
	if before.Rcode != dns.RcodeSuccess || after.Rcode != dns.RcodeSuccess || len(before.Addresses) != 1 || len(after.Addresses) != 1 || before.Addresses[0] != netip.MustParseAddr("127.0.0.1") || after.Addresses[0] != before.Addresses[0] {
		t.Fatalf("before %+v, after %+v", before, after)
	}
	mu.Lock()
	got := strings.Join(queries, ",")
	mu.Unlock()
	if got != "control.test.,app.private.test.,control.test.,app.private.test." {
		t.Fatalf("queries %s", got)
	}
}

func TestResolveRejectsInvalidPrivateEndpointWithoutFallback(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	for _, endpoint := range []string{"not-an-endpoint", "127.0.0.2:53", "127.0.0.1:not-a-port", "127.0.0.1:0"} {
		t.Run(endpoint, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			queries := make(chan string, 4)
			srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
				queries <- q.Question[0].Header().Name
				r := dnsutil.SetReply(q)
				r.Rcode = dns.RcodeNameError
				_ = r.Pack()
				_, _ = io.Copy(w, r)
			})}
			go srv.ListenAndServe()
			defer srv.Shutdown(context.Background())
			p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: first\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\n  - name: second\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {first: '*.one.test', second: '*.two.test'}\n"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = Resolve(context.Background(), p, "app.example.test", dns.TypeA, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": endpoint, "second": pc.LocalAddr().String()}, PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface, Timeout: 50 * time.Millisecond})
			if err == nil {
				t.Fatal("invalid endpoint did not return an error")
			}
			select {
			case q := <-queries:
				t.Fatalf("later upstream received %q", q)
			default:
			}
		})
	}
}

func TestResolveRejectsPublicSpecialAddress(t *testing.T) {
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
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		r := dnsutil.SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.1")}}}
		_ = r.Pack()
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(context.Background(), p, "app.example.test", dns.TypeA, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
	if err != nil {
		t.Fatal(err)
	}
	if got.Rcode != dns.RcodeServerFailure || len(got.Addresses) != 0 {
		t.Fatalf("unsafe public answer: %+v", got)
	}
}

func TestResolveRejectsUnrelatedAnswerOwner(t *testing.T) {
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
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		r := dnsutil.SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: "unrelated.test.", Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		_ = r.Pack()
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(context.Background(), p, "app.example.test", dns.TypeA, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
	if err != nil {
		t.Fatal(err)
	}
	if got.Rcode != dns.RcodeServerFailure || len(got.Addresses) != 0 {
		t.Fatalf("unrelated answer: %+v", got)
	}
}

func TestResolverPinsSelectedNetworkAcrossFamilies(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	var mu sync.Mutex
	var serviceQueries []string
	flip := true
	start := func(label string) string {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
			name := q.Question[0].Header().Name
			r := dnsutil.SetReply(q)
			if name == "control.test." {
				r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.7")}}}
			} else {
				mu.Lock()
				serviceQueries = append(serviceQueries, label)
				count := len(serviceQueries)
				shouldFlip := flip
				mu.Unlock()
				if label == "first" && shouldFlip && count > 1 {
					r.Rcode = dns.RcodeNameError
					r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, CNAME: rdata.CNAME{Target: "missing.test."}}}
				} else if dns.RRToType(q.Question[0]) == dns.TypeA {
					r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.1")}}}
				} else if label == "second" {
					r.Answer = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}, AAAA: rdata.AAAA{Addr: netip.MustParseAddr("::1")}}}
				}
			}
			_ = r.Pack()
			_, _ = io.Copy(w, r)
		})}
		go srv.ListenAndServe()
		t.Cleanup(func() { srv.Shutdown(context.Background()) })
		return pc.LocalAddr().String()
	}
	first, second := start("first"), start("second")
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: first\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\n  - name: second\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8, '::1/128']\nroutes:\n  - domain: '*.example.test'\n    via: {first: '*.one.test', second: '*.two.test'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range [][]uint16{{dns.TypeA, dns.TypeAAAA}, {dns.TypeAAAA, dns.TypeA}} {
		mu.Lock()
		serviceQueries = nil
		mu.Unlock()
		resolver := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": first, "second": second}, Timeout: time.Second})
		for i, typ := range order {
			result, err := resolver.Resolve(context.Background(), "app.example.test", typ)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 && result.Rcode != dns.RcodeSuccess {
				t.Fatalf("first response: %+v", result)
			}
			if i == 0 && typ == dns.TypeAAAA && len(result.Addresses) != 0 {
				t.Fatalf("IPv4-only network returned AAAA: %+v", result)
			}
			if i == 1 && result.Rcode != dns.RcodeNameError {
				t.Fatalf("selected source response: %+v", result)
			}
		}
		mu.Lock()
		got := strings.Join(serviceQueries, ",")
		mu.Unlock()
		if got != "first,first" {
			t.Fatalf("families used different sources: %s", got)
		}
	}
	mu.Lock()
	serviceQueries = nil
	mu.Unlock()
	resolver := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": first, "second": second}, Timeout: time.Second})
	var wg sync.WaitGroup
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		wg.Add(1)
		go func(typ uint16) {
			defer wg.Done()
			if _, err := resolver.Resolve(context.Background(), "app.example.test", typ); err != nil {
				t.Errorf("parallel resolve: %v", err)
			}
		}(typ)
	}
	wg.Wait()
	mu.Lock()
	got := strings.Join(serviceQueries, ",")
	mu.Unlock()
	if got != "first,first" {
		t.Fatalf("parallel families used different sources: %s", got)
	}

	// With a stable IPv4-only first network, NODATA is decisive in either order.
	for _, order := range [][]uint16{{dns.TypeA, dns.TypeAAAA}, {dns.TypeAAAA, dns.TypeA}} {
		mu.Lock()
		serviceQueries = nil
		flip = false
		mu.Unlock()
		resolver := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": first, "second": second}, Timeout: time.Second})
		for _, typ := range order {
			result, err := resolver.Resolve(context.Background(), "app.example.test", typ)
			if err != nil || result.Rcode != dns.RcodeSuccess {
				t.Fatalf("result %+v, %v", result, err)
			}
			if typ == dns.TypeAAAA && len(result.Addresses) != 0 {
				t.Fatalf("IPv4-only network returned AAAA: %+v", result)
			}
			if typ == dns.TypeA && (len(result.Addresses) != 1 || result.Addresses[0] != netip.MustParseAddr("127.0.0.1")) {
				t.Fatalf("IPv4 answer: %+v", result)
			}
		}
		mu.Lock()
		trace := strings.Join(serviceQueries, ",")
		mu.Unlock()
		if trace != "first,first" {
			t.Fatalf("NODATA fell through: %s", trace)
		}
	}

	mu.Lock()
	serviceQueries = nil
	flip = false
	mu.Unlock()
	resolver = NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": first, "second": second}, Timeout: time.Second})
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		wg.Add(1)
		go func(typ uint16) {
			defer wg.Done()
			result, err := resolver.Resolve(context.Background(), "app.example.test", typ)
			if err != nil || result.Rcode != dns.RcodeSuccess || (typ == dns.TypeAAAA && len(result.Addresses) != 0) {
				t.Errorf("parallel result %+v, %v", result, err)
			}
		}(typ)
	}
	wg.Wait()
	mu.Lock()
	got = strings.Join(serviceQueries, ",")
	mu.Unlock()
	if got != "first,first" {
		t.Fatalf("parallel NODATA fell through: %s", got)
	}

	// A later lookup after the source lease expires may select a different network.
	mu.Lock()
	serviceQueries = nil
	flip = true
	mu.Unlock()
	resolver = NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": first, "second": second}, Timeout: time.Second})
	if _, err := resolver.Resolve(context.Background(), "app.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	after, err := resolver.Resolve(context.Background(), "app.example.test", dns.TypeA)
	if err != nil || after.Rcode != dns.RcodeSuccess {
		t.Fatalf("after expiry: %+v, %v", after, err)
	}
	mu.Lock()
	got = strings.Join(serviceQueries, ",")
	mu.Unlock()
	if got != "first,first,second" {
		t.Fatalf("source lease did not expire: %s", got)
	}

}

func TestResolveFollowsPrivateCNAMEOnSameResolver(t *testing.T) {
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
	var mu sync.Mutex
	var names []string
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		mu.Lock()
		names = append(names, name)
		mu.Unlock()
		r := dnsutil.SetReply(q)
		switch name {
		case "control.test.":
			r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.7")}}}
		case "app.private.test.":
			r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, CNAME: rdata.CNAME{Target: "target.private.test."}}}
		case "target.private.test.", "wild.private.test.":
			r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.1")}}}
		case "missing.private.test.":
			r.Rcode = dns.RcodeNameError
			r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 20}, CNAME: rdata.CNAME{Target: "absent.private.test."}}}
			r.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "private.test.", Class: dns.ClassINET, TTL: 60}, SOA: rdata.SOA{Ns: "ns.private.test.", Mbox: "admin.private.test.", Serial: 1, Refresh: 60, Retry: 30, Expire: 300, Minttl: 30}}}
		case "bad.private.test.":
			r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.1")}}, &dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("10.0.0.1")}}}
		default:
			r.Rcode = dns.RcodeNameError
		}
		_ = r.Pack()
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: first\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {first: '*.private.test'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": pc.LocalAddr().String()}, Timeout: time.Second}).Resolve(context.Background(), "App.Example.Test", dns.TypeA)
	if err != nil || result.Name != "app.example.test" || result.Rcode != dns.RcodeSuccess || len(result.Addresses) != 1 || result.Addresses[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("result %+v, %v", result, err)
	}
	for _, tc := range []struct {
		name string
		code uint16
	}{{"wild.example.test", dns.RcodeSuccess}, {"bad.example.test", dns.RcodeServerFailure}} {
		value, err := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": pc.LocalAddr().String()}, Timeout: time.Second}).Resolve(context.Background(), tc.name, dns.TypeA)
		if err != nil || value.Rcode != tc.code || (tc.code != dns.RcodeSuccess && len(value.Addresses) != 0) {
			t.Fatalf("%s: %+v, %v", tc.name, value, err)
		}
	}

	mu.Lock()
	got := strings.Join(names, ",")
	mu.Unlock()
	if got != "control.test.,app.private.test.,target.private.test.,control.test.,wild.private.test.,control.test.,bad.private.test." {
		t.Fatalf("queries %s", got)
	}
}

func TestResolveCNAMEAndAnswerSafety(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	for _, tc := range []struct {
		name  string
		want  uint16
		count int
	}{
		{"complete chain", dns.RcodeSuccess, 1}, {"loop", dns.RcodeServerFailure, 2}, {"long chain", dns.RcodeServerFailure, 9}, {"max chain", dns.RcodeSuccess, 9}, {"mixed alias and address", dns.RcodeServerFailure, 1}, {"mixed addresses", dns.RcodeServerFailure, 1}, {"wildcard owner", dns.RcodeServerFailure, 1}, {"wildcard target", dns.RcodeServerFailure, 1}, {"unrelated answer", dns.RcodeServerFailure, 1}, {"nxdomain alias", dns.RcodeNameError, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			count := 0
			srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
				name := q.Question[0].Header().Name
				mu.Lock()
				count++
				n := count
				mu.Unlock()
				r := dnsutil.SetReply(q)
				alias := func(owner, target string) dns.RR {
					return &dns.CNAME{Hdr: dns.Header{Name: owner, Class: dns.ClassINET, TTL: 30}, CNAME: rdata.CNAME{Target: target}}
				}
				address := func(owner, ip string) dns.RR {
					return &dns.A{Hdr: dns.Header{Name: owner, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(ip)}}
				}
				switch tc.name {
				case "complete chain":
					r.Answer = []dns.RR{address("target.test.", "8.8.8.8"), alias(name, "target.test.")}
				case "loop":
					target := "target.test."
					if n == 2 {
						target = "app.example.test."
					}
					r.Answer = []dns.RR{alias(name, target)}
				case "long chain":
					r.Answer = []dns.RR{alias(name, fmt.Sprintf("n%d.test.", n))}
				case "max chain":
					if n <= 8 {
						r.Answer = []dns.RR{alias(name, fmt.Sprintf("n%d.test.", n))}
					} else {
						r.Answer = []dns.RR{address(name, "8.8.8.8")}
					}
				case "mixed alias and address":
					r.Answer = []dns.RR{alias(name, "target.test."), address(name, "8.8.8.8")}
				case "mixed addresses":
					r.Answer = []dns.RR{address(name, "8.8.8.8"), address(name, "10.0.0.1")}
				case "wildcard owner":
					r.Answer = []dns.RR{address("*.example.test.", "8.8.8.8")}
				case "wildcard target":
					r.Answer = []dns.RR{alias(name, "*.example.test.")}
				case "nxdomain alias":
					r.Rcode = dns.RcodeNameError
					r.Answer = []dns.RR{alias(name, "target.test.")}
				case "unrelated answer":
					r.Answer = []dns.RR{alias(name, "target.test."), address("other.test.", "8.8.8.8")}
				}
				_ = r.Pack()
				_, _ = io.Copy(w, r)
			})}
			go srv.ListenAndServe()
			defer srv.Shutdown(context.Background())
			p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := NewResolver(p, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface, Timeout: time.Second}).Resolve(context.Background(), "App.Example.Test", dns.TypeA)
			if err != nil || got.Name != "app.example.test" || got.Rcode != tc.want {
				t.Fatalf("result %+v, %v", got, err)
			}
			if tc.want == dns.RcodeSuccess && (len(got.Addresses) != 1 || got.Addresses[0] != netip.MustParseAddr("8.8.8.8")) {
				t.Fatalf("addresses %+v", got)
			}
			if tc.want != dns.RcodeSuccess && len(got.Addresses) != 0 {
				t.Fatalf("unsafe address forwarded: %+v", got)
			}
			mu.Lock()
			observed := count
			mu.Unlock()
			if observed != tc.count {
				t.Fatalf("queries %d want %d", observed, tc.count)
			}
		})
	}
}

func TestResolveRejectsNonPublicIPv6(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("interface binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	for _, ip := range []string{"::1", "fc00::1", "fe80::1", "2001:db8::1", "4000::1"} {
		t.Run(ip, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
				r := dnsutil.SetReply(q)
				r.Answer = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 30}, AAAA: rdata.AAAA{Addr: netip.MustParseAddr(ip)}}}
				_ = r.Pack()
				_, _ = io.Copy(w, r)
			})}
			go srv.ListenAndServe()
			defer srv.Shutdown(context.Background())
			p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := Resolve(context.Background(), p, "app.example.test", dns.TypeAAAA, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
			if err != nil || got.Rcode != dns.RcodeServerFailure || len(got.Addresses) != 0 {
				t.Fatalf("unsafe address: %+v, %v", got, err)
			}
		})
	}
}

func TestResolveNegativeMetadataAndAD(t *testing.T) {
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
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		r := dnsutil.SetReply(q)
		r.AuthenticatedData = true
		r.Rcode = dns.RcodeNameError
		r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 20}, CNAME: rdata.CNAME{Target: "absent.example.test."}}}
		r.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: 60}, SOA: rdata.SOA{Ns: "ns.example.test.", Mbox: "admin.example.test.", Serial: 1, Refresh: 60, Retry: 30, Expire: 300, Minttl: 30}}}
		_ = r.Pack()
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := Resolve(context.Background(), p, "app.example.test", dns.TypeA, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
	if err != nil || result.Rcode != dns.RcodeNameError || !result.HasNegativeTTL || result.NegativeTTL != 20*time.Second || result.AuthenticatedData {
		t.Fatalf("negative metadata %+v, %v", result, err)
	}
}

func TestResolveTTLMetadata(t *testing.T) {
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
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		r := dnsutil.SetReply(q)
		r.AuthenticatedData = true
		switch name {
		case "positive.example.test.":
			r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 20}, CNAME: rdata.CNAME{Target: "target.example.test."}}, &dns.A{Hdr: dns.Header{Name: "target.example.test.", Class: dns.ClassINET, TTL: 50}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		case "aliasnodata.example.test.":
			r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 20}, CNAME: rdata.CNAME{Target: "absent.example.test."}}}
			r.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: 60}, SOA: rdata.SOA{Ns: "ns.example.test.", Mbox: "admin.example.test.", Serial: 1, Refresh: 60, Retry: 30, Expire: 300, Minttl: 30}}}
		case "nodata.example.test.", "unrelated.example.test.":
			zone := "example.test."
			if name == "unrelated.example.test." {
				zone = "other.test."
			}
			r.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: zone, Class: dns.ClassINET, TTL: 60}, SOA: rdata.SOA{Ns: "ns.example.test.", Mbox: "admin.example.test.", Serial: 1, Refresh: 60, Retry: 30, Expire: 300, Minttl: 30}}}
		}
		_ = r.Pack()
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	opts := ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface}
	positive, err := Resolve(context.Background(), p, "positive.example.test", dns.TypeA, opts)
	if err != nil || positive.Rcode != dns.RcodeSuccess || !positive.HasTTL || positive.TTL != 20*time.Second || positive.HasNegativeTTL || positive.AuthenticatedData {
		t.Fatalf("positive %+v, %v", positive, err)
	}
	nodata, err := Resolve(context.Background(), p, "nodata.example.test", dns.TypeA, opts)
	if err != nil || nodata.Rcode != dns.RcodeSuccess || len(nodata.Addresses) != 0 || !nodata.HasNegativeTTL || nodata.NegativeTTL != 30*time.Second || nodata.AuthenticatedData {
		t.Fatalf("nodata %+v, %v", nodata, err)
	}
	aliasNoData, err := Resolve(context.Background(), p, "aliasnodata.example.test", dns.TypeA, opts)
	if err != nil || aliasNoData.Rcode != dns.RcodeSuccess || !aliasNoData.HasNegativeTTL || aliasNoData.NegativeTTL != 20*time.Second {
		t.Fatalf("alias nodata %+v, %v", aliasNoData, err)
	}

	unrelated, err := Resolve(context.Background(), p, "unrelated.example.test", dns.TypeA, opts)
	if err != nil || unrelated.Rcode != dns.RcodeSuccess || unrelated.HasNegativeTTL {
		t.Fatalf("unrelated SOA %+v, %v", unrelated, err)
	}
}

func TestResolveRejectsServiceBindingQuestions(t *testing.T) {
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
	defer pc.Close()
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
		if _, err := Resolve(context.Background(), p, "app.example.test", typ, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface}); err == nil {
			t.Fatalf("type %d accepted", typ)
		}
	}
	if err := pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [512]byte
	if _, _, err := pc.ReadFrom(buf[:]); err == nil {
		t.Fatal("unsupported question reached upstream")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}
