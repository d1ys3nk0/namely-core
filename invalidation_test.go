package namely

import (
	"context"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

const privateProfile = "version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: private\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {private: '*.private.test'}\n"

func TestNetworkEventsRecheckPrivateIdentity(t *testing.T) {
	var controls, services atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		reply := dnsutil.SetReply(q)
		address := "127.0.0.1"
		if name == "control.test." {
			controls.Add(1)
			address = "127.0.0.7"
		} else {
			services.Add(1)
		}
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(address)}}}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})
	p, err := ParseProfile(strings.NewReader(privateProfile))
	if err != nil {
		t.Fatal(err)
	}
	opts := ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"private": endpoint}, PublicEndpoint: endpoint, PublicInterface: iface}
	r := NewResolver(p, opts)
	lookup := func() {
		t.Helper()
		v, e := r.Resolve(context.Background(), "app.example.test", dns.TypeA)
		if e != nil || len(v.Addresses) != 1 {
			t.Fatalf("lookup %+v %v", v, e)
		}
	}
	lookup()
	lookup()
	if controls.Load() != 1 || services.Load() != 1 {
		t.Fatal("warm lookup not cached")
	}
	for _, event := range []string{"wifi", "ethernet", "vpn", "sleep", "wake"} {
		t.Run(event, func(t *testing.T) {
			before := controls.Load()
			r.Invalidate()
			lookup()
			if controls.Load() != before+1 {
				t.Fatal("identity not rechecked")
			}
		})
	}
	before := controls.Load()
	fresh := NewResolver(p, opts)
	v, e := fresh.Resolve(context.Background(), "app.example.test", dns.TypeA)
	if e != nil || len(v.Addresses) != 1 || controls.Load() != before+1 {
		t.Fatalf("cold start %+v %v", v, e)
	}
	before = services.Load()
	controlsBefore := controls.Load()
	start := time.Now()
	time.Sleep(1200 * time.Millisecond)
	t.Logf("idle interval %s: %d service and %d identity queries", time.Since(start), services.Load()-before, controls.Load()-controlsBefore)
	if services.Load() != before || controls.Load() != controlsBefore {
		t.Fatal("idle resolver sent service queries")
	}
}

func TestInvalidationRejectsDelayedRepliesForInitiatorAndJoiner(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	delivered := make(chan struct{}, 1)
	var services atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		reply := dnsutil.SetReply(q)
		addr := "127.0.0.7"
		if name != "control.test." {
			n := services.Add(1)
			if n == 1 {
				entered <- struct{}{}
				<-release
				addr = "127.0.0.1"
			} else {
				addr = "127.0.0.2"
			}
		}
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(addr)}}}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
		if name != "control.test." && addr == "127.0.0.1" {
			delivered <- struct{}{}
		}
	})
	p, err := ParseProfile(strings.NewReader(privateProfile))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"private": endpoint}, PublicEndpoint: endpoint, PublicInterface: iface})
	results := make(chan Resolution, 2)
	lookup := func() { v, _ := r.Resolve(context.Background(), "app.example.test", dns.TypeA); results <- v }
	go lookup()
	<-entered
	go lookup()
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		f := r.flights["app.example.test"]
		joined := f != nil && f.waiters == 2
		r.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("joiner did not join")
		}
		runtime.Gosched()
	}
	r.Invalidate()
	for i := 0; i < 2; i++ {
		select {
		case v := <-results:
			if len(v.Addresses) != 1 || v.Addresses[0].String() != "127.0.0.2" {
				close(release)
				t.Fatalf("old result: %+v", v)
			}
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("lookup did not resume")
		}
	}
	close(release)
	select {
	case <-delivered:
	case <-time.After(time.Second):
		t.Fatal("old response was not sent")
	}
	v, err := r.Resolve(context.Background(), "app.example.test", dns.TypeA)
	if err != nil || len(v.Addresses) != 1 || v.Addresses[0].String() != "127.0.0.2" || services.Load() != 2 {
		t.Fatalf("cache after old reply: %+v %v queries %d", v, err, services.Load())
	}
}

func TestReloadValidatesBeforeReplacingAndInvalidates(t *testing.T) {
	var controls atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		reply := dnsutil.SetReply(q)
		address := "127.0.0.1"
		if name == "control.test." {
			controls.Add(1)
			address = "127.0.0.7"
		} else if strings.HasSuffix(name, ".new.test.") {
			address = "127.0.0.2"
		}
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(address)}}}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})
	p, err := ParseProfile(strings.NewReader(privateProfile))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"private": endpoint}, PublicEndpoint: endpoint, PublicInterface: iface})
	lookup := func(want string) {
		t.Helper()
		v, e := r.Resolve(context.Background(), "app.example.test", dns.TypeA)
		if e != nil || len(v.Addresses) != 1 || v.Addresses[0].String() != want {
			t.Fatalf("lookup %+v %v", v, e)
		}
	}
	lookup("127.0.0.1")
	if err := r.Reload(strings.NewReader("version: 99\n")); err == nil {
		t.Fatal("invalid profile accepted")
	}
	lookup("127.0.0.1")
	if controls.Load() != 1 {
		t.Fatal("invalid reload changed state")
	}
	updated := strings.Replace(privateProfile, "*.private.test", "*.new.test", 1)
	if err := r.Reload(strings.NewReader(updated)); err != nil {
		t.Fatal(err)
	}
	lookup("127.0.0.2")
	if controls.Load() != 2 {
		t.Fatal("valid reload did not recheck identity")
	}
}

func TestColdProcessRechecksIdentity(t *testing.T) {
	if os.Getenv("NAMELY_COLD_HELPER") == "1" {
		p, err := ParseProfile(strings.NewReader(privateProfile))
		if err != nil {
			t.Fatal(err)
		}
		endpoint, iface := os.Getenv("NAMELY_TEST_ENDPOINT"), os.Getenv("NAMELY_TEST_INTERFACE")
		r := NewResolver(p, ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"private": endpoint}, PublicEndpoint: endpoint, PublicInterface: iface})
		v, err := r.Resolve(context.Background(), "app.example.test", dns.TypeA)
		if err != nil || len(v.Addresses) != 1 {
			t.Fatalf("cold lookup %+v %v", v, err)
		}
		return
	}
	var controls atomic.Int32
	endpoint, iface := cacheFixture(t, func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		reply := dnsutil.SetReply(q)
		address := "127.0.0.1"
		if name == "control.test." {
			controls.Add(1)
			address = "127.0.0.7"
		}
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(address)}}}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		cmd := exec.Command(binary, "-test.run=^TestColdProcessRechecksIdentity$")
		cmd.Env = append(os.Environ(), "NAMELY_COLD_HELPER=1", "NAMELY_TEST_ENDPOINT="+endpoint, "NAMELY_TEST_INTERFACE="+iface)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cold process: %v: %s", err, out)
		}
	}
	if controls.Load() != 2 {
		t.Fatalf("expected identity query per process, got %d", controls.Load())
	}
}
