package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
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

func TestPortableServeAnalyticsOptInAndFaultContinuity(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("analytics store is supported on Darwin and Linux")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(dir, "profile.yml")
	if err := os.WriteFile(profile, []byte("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	query := func(args ...string) int {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ready := make(chan string, 1)
		var stderr bytes.Buffer
		done := make(chan int, 1)
		go func() {
			argv := append([]string{"serve", "--config", profile, "--listen", "127.0.0.1:0"}, args...)
			done <- cli.Run(ctx, argv, lineWriter(ready), &stderr, "test")
		}()
		select {
		case line := <-ready:
			addr := strings.TrimSpace(strings.TrimPrefix(line, "listening "))
			lookup, stop := context.WithTimeout(ctx, time.Second)
			defer stop()
			iface := "lo"
			if runtime.GOOS == "darwin" {
				iface = "lo0"
			}
			got, err := adapter.Exchange(lookup, "tcp", addr, iface, dnsutil.SetQuestion(new(dns.Msg), "query.example.test.", dns.TypeTXT))
			if err != nil || got.Rcode != dns.RcodeServerFailure {
				t.Fatalf("DNS response: %+v %v", got, err)
			}
		case code := <-done:
			t.Fatalf("serve exited before readiness: %d %s", code, &stderr)
		case <-time.After(4 * time.Second):
			t.Fatal("serve did not report readiness")
		}
		cancel()
		code := <-done
		if code != 0 {
			t.Fatalf("serve shutdown: %d %s", code, &stderr)
		}
		if strings.Contains(stderr.String(), "query.example.test") {
			t.Fatalf("DNS name in analytics diagnostic: %s", &stderr)
		}
		return stderr.Len()
	}
	query()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "profile.yml" {
		t.Fatalf("files with collection off: %v %v", files, err)
	}
	statsPath := filepath.Join(dir, "analytics")
	query("--stats-dir", statsPath, "--stats-retain-events", "30m", "--stats-retain-hourly", "2d", "--stats-retain-daily", "3d")
	var out, errout bytes.Buffer
	if code := cli.Run(context.Background(), []string{"stats", "status", "--stats-dir", statsPath, "--json"}, &out, &errout, "test"); code != 0 {
		t.Fatalf("status: %d %s", code, &errout)
	}
	var status struct {
		Clients uint64 `json:"committed_clients"`
		State   string `json:"state"`
	}
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status.Clients != 1 || status.State != "stopped" {
		t.Fatalf("status: %s %v", &out, err)
	}
	if code := cli.Run(context.Background(), []string{"stats", "--stats-dir", statsPath, "clear"}, &out, &errout, "test"); code != 0 {
		t.Fatalf("clear: %d %s", code, &errout)
	}
	if err := os.Chmod(statsPath, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(statsPath, 0700) })
	if query("--stats-dir", statsPath) == 0 {
		t.Fatal("expected write access diagnostic without an interruption to DNS")
	}
}

type lineWriter chan string

func (w lineWriter) Write(data []byte) (int, error) {
	w <- string(data)
	return len(data), nil
}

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
		case "ipv6.example.test.":
			m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 30}, AAAA: rdata.AAAA{Addr: netip.MustParseAddr("2001:4860:4860::8888")}}}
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
		qtype   uint16
	}{{"positive", 0, "8.8.8.8", dns.TypeA}, {"ipv6", 0, "2001:4860:4860::8888", dns.TypeAAAA}, {"nodata", 0, "", dns.TypeA}, {"absent", 3, "", dns.TypeA}, {"failure", 2, "", dns.TypeA}} {
		t.Run(tc.name, func(t *testing.T) {
			name := tc.name + ".example.test"
			direct, err := namely.NewResolver(p, opts).Resolve(context.Background(), name, tc.qtype)
			if err != nil || direct.Rcode != tc.rcode {
				t.Fatalf("direct: %+v %v", direct, err)
			}
			if tc.address == "" && len(direct.Addresses) != 0 {
				t.Fatalf("direct unexpected addresses: %v", direct.Addresses)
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
				msg, err := adapter.Exchange(ctx, network, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), name+".", tc.qtype))
				cancel()
				_ = s.Close()
				if err != nil || msg.Rcode != tc.rcode {
					t.Fatalf("%s: %+v %v", network, msg, err)
				}
				if tc.address == "" && len(msg.Answer) != 0 {
					t.Fatalf("%s unexpected answer: %v", network, msg.Answer)
				}
				if tc.address != "" {
					if len(msg.Answer) != 1 || !strings.Contains(msg.Answer[0].String(), tc.address) {
						t.Fatalf("%s answer: %v", network, msg.Answer)
					}
				}
			}
			var out, errout bytes.Buffer
			code := cli.RunWithOptions(context.Background(), []string{"lookup", "-config", path, "-type", map[uint16]string{dns.TypeA: "A", dns.TypeAAAA: "AAAA"}[tc.qtype], name}, &out, &errout, "test", opts)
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
			} else if name == "failure.one.test." {
				m.Rcode = dns.RcodeServerFailure
			} else if name == "invalid.one.test." {
				m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.8")}}}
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
	for _, tc := range []struct {
		name           string
		rcode          uint16
		address, trace string
	}{
		{"app", 0, "127.0.0.8", "first:control.test.,first:app.one.test.,second:control.test.,second:app.two.test."},
		{"failure", 2, "", "first:control.test.,first:failure.one.test."},
		{"invalid", 2, "", "first:control.test.,first:invalid.one.test."},
	} {
		for _, mode := range []string{"direct", "udp", "tcp", "cli"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				name := tc.name + ".example.test"
				r := namely.NewResolver(p, opts)
				switch mode {
				case "direct":
					got, err := r.Resolve(context.Background(), name, 1)
					if err != nil || got.Rcode != tc.rcode || (tc.address == "" && len(got.Addresses) != 0) || (tc.address != "" && (len(got.Addresses) != 1 || got.Addresses[0].String() != tc.address)) {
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
					got, err := adapter.Exchange(ctx, mode, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), name+".", dns.TypeA))
					if err != nil || got.Rcode != tc.rcode || (tc.address == "" && len(got.Answer) != 0) || (tc.address != "" && (len(got.Answer) != 1 || got.Answer[0].(*dns.A).A.Addr.String() != tc.address)) {
						t.Fatalf("%+v %v", got, err)
					}
				case "cli":
					var out, errout bytes.Buffer
					if code := cli.RunWithOptions(context.Background(), []string{"lookup", "-config", path, name}, &out, &errout, "test", opts); (code == 0) != (tc.rcode == 0) || !strings.Contains(out.String(), fmt.Sprintf("rcode %d", tc.rcode)) || (tc.address != "" && !strings.Contains(out.String(), tc.address)) {
						t.Fatalf("%d %q %q", code, out.String(), errout.String())
					}
				}
				mu.Lock()
				got := strings.Join(trace, ",")
				trace = nil
				mu.Unlock()
				want := tc.trace
				if got != want {
					t.Fatalf("trace %q want %q", got, want)
				}
			})
		}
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
			result := make(chan error, 1)
			r := namely.NewResolver(p, opts)
			var s *namely.PolicyServer
			if mode == "udp" || mode == "tcp" {
				s, err = namely.ListenResolver(mode, "127.0.0.1:0", r)
				if err != nil {
					t.Fatal(err)
				}
			}
			go func() {
				switch mode {
				case "direct":
					_, err := r.Resolve(ctx, "pending.example.test", 1)
					result <- err
				case "cli":
					var out, errout bytes.Buffer
					code := cli.RunWithOptions(ctx, []string{"lookup", "-config", path, "pending.example.test"}, &out, &errout, "test", opts)
					if code != 1 || !strings.Contains(errout.String(), context.Canceled.Error()) {
						result <- fmt.Errorf("code=%d output=%q error=%q", code, out.String(), errout.String())
					} else {
						result <- context.Canceled
					}
				default:
					_, err := adapter.Exchange(ctx, mode, s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "pending.example.test.", dns.TypeA))
					result <- err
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
				closed := make(chan error, 1)
				go func() { closed <- s.Close() }()
				select {
				case err := <-closed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("listener shutdown blocked before client cancellation")
				}
			}
			cancel()
			select {
			case err := <-result:
				if (mode == "direct" || mode == "cli") && !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation error: %v", err)
				}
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
