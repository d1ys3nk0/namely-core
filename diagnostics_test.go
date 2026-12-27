package namely

import (
	"context"
	"io"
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

func TestExplanationReportsCacheAndLease(t *testing.T) {
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) { cacheReply(w, q, dns.RcodeSuccess, 30) })
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface, Clock: func() time.Time { return time.Unix(100, 0) }})
	_, cold, err := r.ResolveWithDiagnostics(context.Background(), "cache.example.test", dns.TypeA)
	if err != nil || cold.Cache != "miss" || cold.SelectedNetwork != "public" || cold.LeaseRemaining <= 0 {
		t.Fatalf("cold explanation: %+v, %v", cold, err)
	}
	_, warm, err := r.ResolveWithDiagnostics(context.Background(), "cache.example.test", dns.TypeA)
	if err != nil || warm.Cache != "hit" || warm.SelectedNetwork != "public" || warm.LeaseRemaining <= 0 {
		t.Fatalf("warm explanation: %+v, %v", warm, err)
	}
}

func TestExplanationDistinguishesNetworkDecisions(t *testing.T) {
	for _, tc := range []struct{ behavior, cause string }{
		{"identity", "identity_failure"}, {"negative", "nxdomain"}, {"nodata", "nodata"}, {"timeout", "timeout"}, {"range", "range_violation"}, {"route", "route_error"},
	} {
		t.Run(tc.behavior, func(t *testing.T) {
			endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
				reply := dnsutil.SetReply(q)
				if q.Question[0].Header().Name == "control.test." {
					if tc.behavior == "identity" {
						reply.Rcode = dns.RcodeNameError
					} else {
						reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: "control.test.", Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.7")}}}
					}
				} else {
					switch tc.behavior {
					case "negative":
						reply.Rcode = dns.RcodeNameError
					case "timeout":
						return
					case "range", "route":
						addr := "10.0.0.1"
						if tc.behavior == "route" {
							addr = "192.0.2.1"
						}
						reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(addr)}}}
					}
				}
				_ = reply.Pack()
				_, _ = io.Copy(w, reply)
			})
			p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: private\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8, 192.0.2.0/24]\nroutes:\n  - domain: '*.example.test'\n    via: {private: '*.internal.test'}\n"))
			if err != nil {
				t.Fatal(err)
			}
			r := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"private": endpoint}, PublicEndpoint: endpoint, PublicInterface: iface, Timeout: 20 * time.Millisecond})
			_, d, err := r.ResolveWithDiagnostics(context.Background(), "app.example.test", dns.TypeA)
			if err != nil {
				t.Fatal(err)
			}
			if d.Rule != "*.example.test" {
				t.Fatalf("rule: %+v", d)
			}
			found := false
			for _, event := range d.Events {
				if event.Network == "private" && event.Cause == tc.cause {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %s: %+v", tc.cause, d)
			}
		})
	}
}

func TestExplanationForJoinedRequests(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var calls atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		cacheReply(w, q, dns.RcodeSuccess, 30)
	})
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface})
	results := make(chan Diagnostics, 2)
	request := func() {
		_, d, err := r.ResolveWithDiagnostics(context.Background(), "shared.example.test", dns.TypeA)
		if err != nil {
			t.Error(err)
		}
		results <- d
	}
	go request()
	<-entered
	go request()
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		f := r.flights["shared.example.test"]
		joined := f != nil && f.waiters == 2
		r.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("request did not join")
		}
		runtime.Gosched()
	}
	close(release)
	a, b := <-results, <-results
	if calls.Load() != 1 || !((a.Cache == "miss" && b.Cache == "joined") || (a.Cache == "joined" && b.Cache == "miss")) || a.SelectedNetwork != "public" || b.SelectedNetwork != "public" {
		t.Fatalf("calls=%d explanations=%+v %+v", calls.Load(), a, b)
	}
	if len(a.Events) == 0 || len(b.Events) == 0 {
		t.Fatalf("missing events: %+v %+v", a, b)
	}
	a.Events[0].Cause = "changed"
	if b.Events[0].Cause == "changed" {
		t.Fatal("explanations share mutable events")
	}
}

func TestExplanationShowsReusedPublicLease(t *testing.T) {
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) { cacheReply(w, q, dns.RcodeSuccess, 30) })
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(p, ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface})
	if _, _, err := r.ResolveWithDiagnostics(context.Background(), "lease.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	_, d, err := r.ResolveWithDiagnostics(context.Background(), "lease.example.test", dns.TypeAAAA)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range d.Events {
		if event.Public && event.Cause == "lease_selected" {
			found = true
		}
	}
	if !found || !d.SelectedPublic {
		t.Fatalf("missing public lease decision: %+v", d)
	}
}

func TestExplanationPublicAliasNXDOMAIN(t *testing.T) {
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		reply := dnsutil.SetReply(q)
		if q.Question[0].Header().Name == "alias.example.test." {
			reply.Answer = []dns.RR{&dns.CNAME{Hdr: dns.Header{Name: "alias.example.test.", Class: dns.ClassINET, TTL: 30}, CNAME: rdata.CNAME{Target: "missing.example.test."}}}
		} else {
			reply.Rcode = dns.RcodeNameError
		}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface})
	result, d, err := r.ResolveWithDiagnostics(context.Background(), "alias.example.test", dns.TypeA)
	if err != nil || result.Rcode != dns.RcodeNameError {
		t.Fatalf("result %+v: %v", result, err)
	}
	for _, e := range d.Events {
		if e.Public && e.Cause == "nodata" {
			t.Fatalf("incorrect nodata: %+v", d)
		}
		if e.Public && e.Cause == "nxdomain" {
			return
		}
	}
	t.Fatalf("missing nxdomain: %+v", d)
}

func TestExplanationEventsFollowNetworkOrder(t *testing.T) {
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) { cacheReply(w, q, dns.RcodeNameError, 30) })
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: first\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\n  - name: second\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {first: '*.internal.test'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": endpoint}, PublicEndpoint: endpoint, PublicInterface: iface})
	_, d, err := r.ResolveWithDiagnostics(context.Background(), "app.example.test", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Events) < 2 || d.Events[0].Network != "first" || d.Events[0].Cause != "identity_failure" || d.Events[1].Network != "second" || d.Events[1].Cause != "not_mapped" {
		t.Fatalf("incorrect order: %+v", d)
	}
}
