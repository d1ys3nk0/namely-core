package namely

import (
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

// TestSyntheticPerformance records local fixture measurements, not network or platform guarantees.
func TestSyntheticPerformance(t *testing.T) {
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
	var calls atomic.Int64
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		reply := dnsutil.SetReply(q)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		_ = reply.Pack()
		_, _ = io.Copy(w, reply)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	p, err := ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(p, ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface, Clock: func() time.Time { return time.Unix(100, 0) }})
	lookup := func() {
		result, err := r.Resolve(context.Background(), "perf.example.test", dns.TypeA)
		if err != nil || len(result.Addresses) != 1 {
			t.Fatalf("lookup: %v, %v", result, err)
		}
	}
	cold := make([]time.Duration, 100)
	warm := make([]time.Duration, 1000)
	for i := range cold {
		r.Invalidate()
		start := time.Now()
		lookup()
		cold[i] = time.Since(start)
	}
	if got := calls.Load(); got != int64(len(cold)) {
		t.Fatalf("cold upstream count %d", got)
	}
	for i := range warm {
		start := time.Now()
		lookup()
		warm[i] = time.Since(start)
	}
	if got := calls.Load(); got != int64(len(cold)) {
		t.Fatalf("warm lookups caused upstream traffic: %d", got)
	}
	warmAllocs := testing.AllocsPerRun(100, lookup)
	coldAllocs := testing.AllocsPerRun(100, func() { r.Invalidate(); lookup() })
	sort.Slice(cold, func(i, j int) bool { return cold[i] < cold[j] })
	sort.Slice(warm, func(i, j int) bool { return warm[i] < warm[j] })
	t.Logf("cold n=%d p50=%s p95=%s; warm n=%d p50=%s p95=%s; allocations cold=%.1f warm=%.1f; upstream cold=%d warm=%d; allocation-probe upstream=%d", len(cold), cold[49], cold[94], len(warm), warm[499], warm[949], coldAllocs, warmAllocs, len(cold), 0, calls.Load()-int64(len(cold)))
}
