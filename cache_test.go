package namely

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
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

// cacheFixture runs only a synthetic loopback DNS endpoint.
func cacheFixture(t *testing.T, handler dns.HandlerFunc) (string, string) {
	t.Helper()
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
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return pc.LocalAddr().String(), iface
}
func cacheProfile(t *testing.T) Profile {
	t.Helper()
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func cacheReply(w dns.ResponseWriter, q *dns.Msg, code uint16, ttl uint32) {
	reply := dnsutil.SetReply(q)
	reply.Rcode = code
	if code == dns.RcodeSuccess && dns.RRToType(q.Question[0]) == dns.TypeA {
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: ttl}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
	} else if code == dns.RcodeNameError || code == dns.RcodeSuccess {
		reply.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: ttl}, SOA: rdata.SOA{Ns: "ns.example.test.", Mbox: "admin.example.test.", Minttl: ttl}}}
	}
	_ = reply.Pack()
	_, _ = io.Copy(w, reply)
}

func TestResolverCoalescesAndSurvivesWaiterCancellation(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		cacheReply(w, q, dns.RcodeSuccess, 30)
	})
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface})
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := r.Resolve(ctx, "same.example.test", dns.TypeA); first <- err }()
	<-entered
	second := make(chan Resolution, 1)
	go func() { v, _ := r.Resolve(context.Background(), "same.example.test", dns.TypeA); second <- v }()
	// Wait until the second caller joins the active flight before canceling its peer.
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		f := r.flights["same.example.test"]
		joined := f != nil && f.waiters == 2
		r.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second caller did not join")
		}
		runtime.Gosched()
	}
	cancel()
	if err := <-first; err != context.Canceled {
		t.Fatalf("canceled waiter: %v", err)
	}
	close(release)
	if v := <-second; len(v.Addresses) != 1 {
		t.Fatalf("remaining waiter: %+v", v)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("got %d upstream requests", n)
	}
}

func TestResolverNegativeKindsTransientAndZeroTTL(t *testing.T) {
	var calls atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		n := calls.Add(1)
		name := q.Question[0].Header().Name
		switch {
		case strings.HasPrefix(name, "fail.") && n == 1:
			cacheReply(w, q, dns.RcodeServerFailure, 30)
		case strings.HasPrefix(name, "missing."):
			cacheReply(w, q, dns.RcodeNameError, 30)
		case strings.HasPrefix(name, "zero."):
			cacheReply(w, q, dns.RcodeSuccess, 0)
		default:
			cacheReply(w, q, dns.RcodeSuccess, 30)
		}
	})
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface})
	query := func(name string, typ uint16) Resolution {
		t.Helper()
		v, e := r.Resolve(context.Background(), name, typ)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	if v := query("fail.example.test", dns.TypeA); v.Rcode != dns.RcodeServerFailure {
		t.Fatalf("first %+v", v)
	}
	if v := query("fail.example.test", dns.TypeA); len(v.Addresses) != 1 {
		t.Fatalf("retry %+v", v)
	}
	before := calls.Load()
	a := query("missing.example.test", dns.TypeA)
	b := query("missing.example.test", dns.TypeA)
	if a.Rcode != dns.RcodeNameError || b.Rcode != dns.RcodeNameError || calls.Load() != before+1 {
		t.Fatalf("NXDOMAIN %+v %+v", a, b)
	}
	before = calls.Load()
	a = query("nodata.example.test", dns.TypeAAAA)
	b = query("nodata.example.test", dns.TypeAAAA)
	if a.Rcode != dns.RcodeSuccess || b.Rcode != dns.RcodeSuccess || len(a.Addresses) != 0 || calls.Load() != before+1 {
		t.Fatalf("NODATA %+v %+v", a, b)
	}
	if v := query("nodata.example.test", dns.TypeA); len(v.Addresses) != 1 {
		t.Fatalf("type separation %+v", v)
	}
	before = calls.Load()
	_ = query("zero.example.test", dns.TypeA)
	_ = query("zero.example.test", dns.TypeA)
	if calls.Load() != before+2 {
		t.Fatal("zero TTL was cached")
	}
}

func TestResolverCapsTTLAndBoundsCache(t *testing.T) {
	var calls atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		cacheReply(w, q, dns.RcodeSuccess, 30)
	})
	now := time.Unix(100, 0)
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface, Clock: func() time.Time { return now }})
	v, err := r.Resolve(context.Background(), "first.example.test", dns.TypeA)
	if err != nil || v.TTL != time.Second {
		t.Fatalf("capped TTL %+v %v", v, err)
	}
	now = now.Add(500 * time.Millisecond)
	v, err = r.Resolve(context.Background(), "first.example.test", dns.TypeA)
	if err != nil || v.TTL != 500*time.Millisecond {
		t.Fatalf("remaining TTL %+v %v", v, err)
	}
	now = now.Add(500 * time.Millisecond)
	_, _ = r.Resolve(context.Background(), "first.example.test", dns.TypeA)
	if calls.Load() != 2 {
		t.Fatal("expired lease was reused")
	}
	for i := 0; i < 1100; i++ {
		_, err = r.Resolve(context.Background(), fmt.Sprintf("n%d.example.test", i), dns.TypeA)
		if err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	n := len(r.cache)
	selections := len(r.choices)
	r.mu.Unlock()
	if n > 1024 || selections > 1024 {
		t.Fatalf("unbounded state: %d %d", n, selections)
	}
}

func TestEarlierPrivateNXDOMAINDoesNotHideNewPrivateRecord(t *testing.T) {
	var exists atomic.Bool
	var privateQueries, publicQueries atomic.Int32
	var clock atomic.Int64
	clock.Store(time.Unix(100, 0).UnixNano())
	private, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		reply := dnsutil.SetReply(q)
		if name == "control.test." {
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.7")}}}
		} else {
			privateQueries.Add(1)
			if exists.Load() {
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.1")}}}
			} else {
				reply.Rcode = dns.RcodeNameError
				reply.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "private.test.", Class: dns.ClassINET, TTL: 1}, SOA: rdata.SOA{Ns: "ns.private.test.", Mbox: "admin.private.test.", Minttl: 1}}}
			}
		}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})
	public, _ := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		publicQueries.Add(1)
		clock.Add(int64(500 * time.Millisecond))
		cacheReply(w, q, dns.RcodeSuccess, 30)
	})
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: private\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {private: '*.private.test'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"private": private}, PublicEndpoint: public, PublicInterface: iface, Clock: func() time.Time { return time.Unix(0, clock.Load()) }})
	first, err := r.Resolve(context.Background(), "new.example.test", dns.TypeA)
	if err != nil || len(first.Addresses) != 1 || first.Addresses[0].String() != "8.8.8.8" || first.TTL != 500*time.Millisecond {
		t.Fatalf("public result: %+v %v", first, err)
	}
	exists.Store(true)
	cached, err := r.Resolve(context.Background(), "new.example.test", dns.TypeA)
	if err != nil || cached.Addresses[0].String() != "8.8.8.8" {
		t.Fatalf("cached public: %+v %v", cached, err)
	}
	clock.Add(int64(500 * time.Millisecond))
	second, err := r.Resolve(context.Background(), "new.example.test", dns.TypeA)
	if err != nil || len(second.Addresses) != 1 || second.Addresses[0].String() != "127.0.0.1" {
		t.Fatalf("private result: %+v %v", second, err)
	}
	if privateQueries.Load() != 2 || publicQueries.Load() != 1 {
		t.Fatalf("private %d public %d", privateQueries.Load(), publicQueries.Load())
	}
}

func TestResolverDoesNotSerializeDifferentNamesAndCancelsAbandonedWork(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		if calls.Add(1) == 1 {
			entered <- struct{}{}
			<-release
		}
		cacheReply(w, q, dns.RcodeSuccess, 30)
	})
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := r.Resolve(ctx, "blocked.example.test", dns.TypeA); done <- err }()
	<-entered
	other, err := r.Resolve(context.Background(), "other.example.test", dns.TypeA)
	if err != nil || len(other.Addresses) != 1 {
		t.Fatalf("independent lookup: %+v %v", other, err)
	}
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("cancellation: %v", err)
	}
	replacement, err := r.Resolve(context.Background(), "blocked.example.test", dns.TypeA)
	if err != nil || len(replacement.Addresses) != 1 {
		t.Fatalf("replacement: %+v %v", replacement, err)
	}
	close(release)
	if calls.Load() != 3 {
		t.Fatalf("expected three upstream lookups, got %d", calls.Load())
	}
}

func TestExpiredSelectionIsReevaluatedAfterSlowLookup(t *testing.T) {
	var calls atomic.Int32
	var clock atomic.Int64
	clock.Store(time.Unix(100, 0).UnixNano())
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		if calls.Add(1) == 2 {
			clock.Add(int64(time.Second))
		}
		cacheReply(w, q, dns.RcodeSuccess, 30)
	})
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface, Clock: func() time.Time { return time.Unix(0, clock.Load()) }})
	if _, err := r.Resolve(context.Background(), "slow.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), "slow.example.test", dns.TypeAAAA); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expired in-flight selection was not reevaluated: %d calls", calls.Load())
	}
}

func TestCoalescedResultsAreIndependent(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		entered <- struct{}{}
		<-release
		cacheReply(w, q, dns.RcodeSuccess, 30)
	})
	r := NewResolver(cacheProfile(t), ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface})
	const count = 200
	initial := make(chan Resolution, 1)
	results := make(chan Resolution, count)
	go func() { v, _ := r.Resolve(context.Background(), "shared.example.test", dns.TypeA); initial <- v }()
	<-entered
	for i := 0; i < count; i++ {
		go func() { v, _ := r.Resolve(context.Background(), "shared.example.test", dns.TypeA); results <- v }()
	}
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		f := r.flights["shared.example.test"]
		joined := f != nil && f.waiters == count+1
		r.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("callers did not join")
		}
		runtime.Gosched()
	}
	close(release)
	first := <-initial
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for {
			select {
			case <-stop:
				return
			default:
				first.Addresses[0] = netip.MustParseAddr("1.1.1.1")
			}
		}
	}()
	bad := false
	for i := 0; i < count; i++ {
		v := <-results
		if len(v.Addresses) != 1 || v.Addresses[0] != netip.MustParseAddr("8.8.8.8") {
			bad = true
		}
	}
	close(stop)
	writer.Wait()
	if bad {
		t.Fatal("a coalesced result was changed by another caller")
	}
}
