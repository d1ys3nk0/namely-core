package cli_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	"context"
	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
	"strings"
	"testing"

	"github.com/d1ys3nk0/namely-core/cli"
)

func TestVersion(t *testing.T) {
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"version"}, &out, &errout, "test-version")
	if code != 0 || !strings.Contains(out.String(), "test-version") || !strings.Contains(out.String(), "core") {
		t.Fatalf("code=%d output=%q error=%q", code, out.String(), errout.String())
	}
}

func TestPortableModesSharePublicPolicy(t *testing.T) {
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
	var trace []string
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		name := q.Question[0].Header().Name
		mu.Lock()
		trace = append(trace, name)
		mu.Unlock()
		m := dnsutil.SetReply(q)
		switch name {
		case "positive.example.test.":
			m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		case "absent.example.test.":
			m.Rcode = dns.RcodeNameError
		case "failure.example.test.":
			m.Rcode = dns.RcodeServerFailure
		}
		_ = m.Pack()
		_, _ = io.Copy(w, m)
	})}
	go upstream.ListenAndServe()
	defer upstream.Shutdown(context.Background())
	profile := "version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"
	path := filepath.Join(t.TempDir(), "profile.yml")
	if err := os.WriteFile(path, []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := namely.ParseProfile(strings.NewReader(profile))
	if err != nil {
		t.Fatal(err)
	}
	opts := namely.ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface}
	for _, tc := range []struct {
		name    string
		rcode   uint16
		address string
	}{{"positive", 0, "8.8.8.8"}, {"absent", 3, ""}, {"failure", 2, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			name := tc.name + ".example.test"
			direct, err := namely.NewResolver(p, opts).Resolve(context.Background(), name, 1)
			if err != nil || direct.Rcode != tc.rcode {
				t.Fatalf("direct: %+v %v", direct, err)
			}
			if tc.address != "" && (len(direct.Addresses) != 1 || direct.Addresses[0].String() != tc.address) {
				t.Fatalf("direct addresses: %v", direct.Addresses)
			}
			for _, network := range []string{"udp", "tcp"} {
				r := namely.NewResolver(p, opts)
				s, err := namely.ListenResolver(network, "127.0.0.1:0", r)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				msg, err := adapter.Exchange(ctx, network, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), name+".", dns.TypeA))
				cancel()
				_ = s.Close()
				if err != nil || msg.Rcode != tc.rcode {
					t.Fatalf("%s: %+v %v", network, msg, err)
				}
				if tc.address != "" {
					if len(msg.Answer) != 1 || msg.Answer[0].(*dns.A).A.Addr.String() != tc.address {
						t.Fatalf("%s answer: %v", network, msg.Answer)
					}
				}
			}
			var out, errout bytes.Buffer
			code := cli.RunWithOptions(context.Background(), []string{"lookup", "-config", path, name}, &out, &errout, "test", opts)
			if (tc.rcode == 0) != (code == 0) || !strings.Contains(out.String(), fmt.Sprintf("rcode %d", tc.rcode)) || tc.address != "" && !strings.Contains(out.String(), tc.address) {
				t.Fatalf("cli code=%d output=%q error=%q", code, out.String(), errout.String())
			}
			mu.Lock()
			got := append([]string(nil), trace...)
			trace = nil
			mu.Unlock()
			if len(got) != 4 {
				t.Fatalf("upstream trace %v", got)
			}
			for _, q := range got {
				if q != name+"." {
					t.Fatalf("upstream trace %v", got)
				}
			}
		})
	}
}

func TestPortableModesSelectTheSamePrivateNetwork(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	var mu sync.Mutex
	var trace []string
	start := func(label string, answer bool) string {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
			name := q.Question[0].Header().Name
			mu.Lock()
			trace = append(trace, label+":"+name)
			mu.Unlock()
			m := dnsutil.SetReply(q)
			if name == "control.test." {
				m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.7")}}}
			} else if answer {
				m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.8")}}}
			} else {
				m.Rcode = dns.RcodeNameError
			}
			_ = m.Pack()
			_, _ = io.Copy(w, m)
		})}
		go s.ListenAndServe()
		t.Cleanup(func() { s.Shutdown(context.Background()) })
		return pc.LocalAddr().String()
	}
	first, second, public := start("first", false), start("second", true), start("public", false)
	profile := "version: 1\nresolver: 127.0.0.1\nnetworks:\n  - name: first\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\n  - name: second\n    resolver: 127.0.0.1\n    identity: {dns_record: {name: control.test, value: 127.0.0.7}}\n    cidrs: [127.0.0.0/8]\nroutes:\n  - domain: '*.example.test'\n    via: {first: '*.one.test', second: '*.two.test'}\n"
	p, err := namely.ParseProfile(strings.NewReader(profile))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.yml")
	if err := os.WriteFile(path, []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	opts := namely.ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"first": first, "second": second}, PublicEndpoint: public, PublicInterface: iface}
	for _, mode := range []string{"direct", "udp", "tcp", "cli"} {
		t.Run(mode, func(t *testing.T) {
			r := namely.NewResolver(p, opts)
			switch mode {
			case "direct":
				got, err := r.Resolve(context.Background(), "app.example.test", 1)
				if err != nil || len(got.Addresses) != 1 || got.Addresses[0].String() != "127.0.0.8" {
					t.Fatalf("%+v %v", got, err)
				}
			case "udp", "tcp":
				s, err := namely.ListenResolver(mode, "127.0.0.1:0", r)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				got, err := adapter.Exchange(ctx, mode, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "app.example.test.", dns.TypeA))
				if err != nil || len(got.Answer) != 1 || got.Answer[0].(*dns.A).A.Addr.String() != "127.0.0.8" {
					t.Fatalf("%+v %v", got, err)
				}
			case "cli":
				var out, errout bytes.Buffer
				if code := cli.RunWithOptions(context.Background(), []string{"lookup", "-config", path, "app.example.test"}, &out, &errout, "test", opts); code != 0 || !strings.Contains(out.String(), "127.0.0.8") {
					t.Fatalf("%d %q %q", code, out.String(), errout.String())
				}
			}
			mu.Lock()
			got := strings.Join(trace, ",")
			trace = nil
			mu.Unlock()
			want := "first:control.test.,first:app.one.test.,second:control.test.,second:app.two.test."
			if got != want {
				t.Fatalf("trace %q want %q", got, want)
			}
		})
	}
}

func TestPortableCancellationStopsPendingWork(t *testing.T) {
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
	queries := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := &dns.Msg{Data: append(make([]byte, 2), buf[:n]...)}
			if q.Unpack() == nil {
				queries <- q.Question[0].Header().Name
			}
		}
	}()
	profile := "version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"
	p, err := namely.ParseProfile(strings.NewReader(profile))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.yml")
	if err := os.WriteFile(path, []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	opts := namely.ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface, Timeout: time.Minute}
	for _, mode := range []string{"direct", "cli", "udp", "tcp"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan struct{})
			r := namely.NewResolver(p, opts)
			var s *namely.PolicyServer
			if mode == "udp" || mode == "tcp" {
				s, err = namely.ListenResolver(mode, "127.0.0.1:0", r)
				if err != nil {
					t.Fatal(err)
				}
			}
			go func() {
				defer close(result)
				switch mode {
				case "direct":
					_, _ = r.Resolve(ctx, "pending.example.test", 1)
				case "cli":
					var out, errout bytes.Buffer
					cli.RunWithOptions(ctx, []string{"lookup", "-config", path, "pending.example.test"}, &out, &errout, "test", opts)
				default:
					_, _ = adapter.Exchange(ctx, mode, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "pending.example.test.", dns.TypeA))
				}
			}()
			select {
			case q := <-queries:
				if q != "pending.example.test." {
					t.Fatalf("query %q", q)
				}
			case <-time.After(time.Second):
				t.Fatal("no upstream query")
			}
			if s != nil {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case <-result:
			case <-time.After(time.Second):
				t.Fatal("cancellation did not finish")
			}
		})
	}
	_ = pc.Close()
	<-done
}

func TestIndependentResolverInstances(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	start := func(ip string) string {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
			m := dnsutil.SetReply(q)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr(ip)}}}
			_ = m.Pack()
			_, _ = io.Copy(w, m)
		})}
		go s.ListenAndServe()
		t.Cleanup(func() { s.Shutdown(context.Background()) })
		return pc.LocalAddr().String()
	}
	a, b := start("8.8.8.8"), start("1.1.1.1")
	p, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	r1 := namely.NewResolver(p, namely.ResolveOptions{PublicEndpoint: a, PublicInterface: iface})
	r2 := namely.NewResolver(p, namely.ResolveOptions{PublicEndpoint: b, PublicInterface: iface})
	for _, tc := range []struct {
		r    *namely.Resolver
		want string
	}{{r1, "8.8.8.8"}, {r2, "1.1.1.1"}, {r1, "8.8.8.8"}} {
		got, err := tc.r.Resolve(context.Background(), "same.example.test", 1)
		if err != nil || len(got.Addresses) != 1 || got.Addresses[0].String() != tc.want {
			t.Fatalf("%+v %v want %s", got, err, tc.want)
		}
	}
}
