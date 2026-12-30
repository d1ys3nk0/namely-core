package stats_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/cli"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
	"github.com/d1ys3nk0/namely-core/internal/stats"
)

type countingWriter struct{ lines atomic.Int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.lines.Add(int64(strings.Count(string(p), "\n")))
	return len(p), nil
}

// This opt-in workload uses only synthetic names and loopback sockets.
func TestAnalyticsQualification(t *testing.T) {
	if os.Getenv("NAMELY_QUALIFY") == "" {
		t.Skip("set NAMELY_QUALIFY=1")
	}
	duration := 10 * time.Minute
	burst := 30 * time.Second
	if os.Getenv("NAMELY_QUALIFY_SMOKE") != "" {
		duration = 3 * time.Second
		burst = time.Second
	}
	iface := "lo"
	if runtime.GOOS == "darwin" {
		iface = "lo0"
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, out dns.ResponseWriter, q *dns.Msg) {
		time.Sleep(10 * time.Millisecond)
		m := dnsutil.SetReply(q)
		m.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: 60}, SOA: rdata.SOA{Ns: "ns.example.test.", Mbox: "admin.example.test.", Minttl: 30}}}
		if strings.HasPrefix(q.Question[0].Header().Name, "failure.") {
			m.Rcode = dns.RcodeServerFailure
		}
		_ = m.Pack()
		_, _ = io.Copy(out, m)
	})}
	go upstream.ListenAndServe()
	defer upstream.Shutdown(context.Background())
	p, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	dir := privatePath(t)
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	opts := namely.ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface}
	type pair struct{ udp, tcp *namely.PolicyServer }
	var servers [2]pair
	for i := range servers {
		resolver := namely.NewResolver(p, opts)
		var obs *namely.Observer
		if i == 1 {
			obs = w.Observer()
		}
		servers[i].udp, err = namely.ListenResolverWithObserver("udp", "127.0.0.1:0", resolver, obs)
		if err != nil {
			t.Fatal(err)
		}
		servers[i].tcp, err = namely.ListenResolverWithObserver("tcp", "127.0.0.1:0", resolver, obs)
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var reports, reportErrors atomic.Int64
	watch := &countingWriter{}
	watchDone := make(chan int, 1)
	go func() {
		for ctx.Err() == nil {
			if cli.Run(ctx, []string{"stats", "--stats-dir", dir, "--json"}, io.Discard, io.Discard, "") != 0 && ctx.Err() == nil {
				reportErrors.Add(1)
			}
			reports.Add(1)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	go func() {
		watchDone <- cli.Run(ctx, []string{"stats", "watch", "--stats-dir", dir, "--json"}, watch, io.Discard, "")
	}()
	var mem0, mem1 runtime.MemStats
	runtime.ReadMemStats(&mem0)
	run := func(label string, d time.Duration, rate int) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		lat := [2][]time.Duration{}
		var bad [2]atomic.Int64
		start := time.Now()
		count := int(d.Seconds()) * rate
		for n := 0; n < count; n++ {
			due := start.Add(time.Duration(n) * time.Second / time.Duration(rate))
			if wait := time.Until(due); wait > 0 {
				time.Sleep(wait)
			}
			for side := range servers {
				wg.Add(1)
				go func(n, side int) {
					defer wg.Done()
					network := "udp"
					addr := servers[side].udp.Addr()
					if n%2 != 0 {
						network = "tcp"
						addr = servers[side].tcp.Addr()
					}
					name := "repeated.example.test."
					if n%4 == 0 {
						name = fmt.Sprintf("unique-%d.example.test.", n)
					}
					if n%10 == 0 {
						name = "failure.example.test."
					}
					start := time.Now()
					c, done := context.WithTimeout(context.Background(), 3*time.Second)
					reply, e := adapter.Exchange(c, network, addr, iface, dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA))
					done()
					elapsed := time.Since(start)
					expected := uint16(dns.RcodeSuccess)
					if strings.HasPrefix(name, "failure.") {
						expected = dns.RcodeServerFailure
					}
					if e != nil || reply.Rcode != expected {
						bad[side].Add(1)
					}
					mu.Lock()
					lat[side] = append(lat[side], elapsed)
					mu.Unlock()
				}(n, side)
			}
		}
		wg.Wait()
		elapsed := time.Since(start)
		for side := range lat {
			sort.Slice(lat[side], func(i, j int) bool { return lat[side][i] < lat[side][j] })
			t.Logf("%s side=%d count=%d duration=%s rate=%.2f p50=%s p95=%s bad=%d", label, side, len(lat[side]), elapsed, float64(len(lat[side]))/elapsed.Seconds(), lat[side][len(lat[side])/2], lat[side][len(lat[side])*95/100], bad[side].Load())
			if bad[side].Load() != 0 {
				t.Errorf("incorrect DNS replies")
			}
		}
	}
	t.Log("real loopback workload started")
	run("normal", duration, 10)
	time.Sleep(time.Second)
	normal := awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients+s.DroppedClients == uint64(duration.Seconds())*10 })
	t.Logf("normal committed=%d dropped=%d", *normal.Clients, normal.DroppedClients)
	if normal.DroppedClients != 0 || normal.DroppedAttempts != 0 {
		t.Error("normal trace lost analytics records")
	}
	run("burst", burst, 500)
	time.Sleep(3 * time.Second)
	runtime.ReadMemStats(&mem1)
	status, err := stats.ReadStatus(context.Background(), dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("clients=%d exchanges=%d dropped_clients=%d dropped_attempts=%d", *status.Clients, *status.Exchanges, status.DroppedClients, status.DroppedAttempts)
	expectedClients := uint64(duration.Seconds())*10 + uint64(burst.Seconds())*500
	if *status.Clients+status.DroppedClients != expectedClients {
		t.Errorf("clients and known drops do not reconcile with %d receipts", expectedClients)
	}
	err = stats.ReadSnapshot(context.Background(), dir, time.Now(), func(ctx context.Context, snap stats.Snapshot) error {
		rows, e := snap.Tx.QueryContext(ctx, "SELECT cache, count(*) FROM events GROUP BY cache")
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var cache string
			var n int
			if e = rows.Scan(&cache, &n); e != nil {
				return e
			}
			t.Logf("cache=%q count=%d", cache, n)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if reportErrors.Load() != 0 {
		t.Errorf("%d reports failed", reportErrors.Load())
	}
	t.Logf("status=%+v reports=%d total_alloc_bytes=%d mallocs=%d heap_inuse=%d sys=%d", status, reports.Load(), mem1.TotalAlloc-mem0.TotalAlloc, mem1.Mallocs-mem0.Mallocs, mem1.HeapInuse, mem1.Sys)
	entries, _ := os.ReadDir(dir)
	var bytes int64
	for _, entry := range entries {
		info, e := entry.Info()
		if e == nil {
			bytes += info.Size()
		}
	}
	t.Logf("store bytes=%d", bytes)
	cancel()
	select {
	case code := <-watchDone:
		t.Logf("watch lines=%d exit=%d report_errors=%d", watch.lines.Load(), code, reportErrors.Load())
		if code != 0 || watch.lines.Load() == 0 {
			t.Error("watch did not stream successfully")
		}
	case <-time.After(3 * time.Second):
		t.Error("watch did not stop")
	}
	for i, server := range servers {
		failures := 0
		allocs := testing.AllocsPerRun(100, func() {
			c, done := context.WithTimeout(context.Background(), 3*time.Second)
			reply, e := adapter.Exchange(c, "udp", server.udp.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "repeated.example.test.", dns.TypeA))
			done()
			if e != nil || reply.Rcode != dns.RcodeSuccess {
				failures++
			}
		})
		t.Logf("warm UDP allocation probe side=%d allocs_per_request=%.1f errors=%d (includes process background work)", i, allocs, failures)
		if failures != 0 {
			t.Error("allocation probe DNS failed")
		}
	}
	start := time.Now()
	for _, s := range servers {
		_ = s.udp.Close()
		_ = s.tcp.Close()
	}
	err = w.Close()
	t.Logf("shutdown=%s error=%v", time.Since(start), err)
	if err != nil {
		t.Fatal(err)
	}
}

// TestAnalyticsLockedWriterAnswersA verifies real resolver work while SQLite is locked.
func TestAnalyticsLockedWriterAnswersA(t *testing.T) {
	dir := privatePath(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, out dns.ResponseWriter, q *dns.Msg) {
		m := dnsutil.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		_ = m.Pack()
		_, _ = io.Copy(out, m)
	})}
	go upstream.ListenAndServe()
	defer upstream.Shutdown(context.Background())
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	p, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	iface := "lo"
	if runtime.GOOS == "darwin" {
		iface = "lo0"
	}
	resolver := namely.NewResolver(p, namely.ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
	udp, err := namely.ListenResolverWithObserver("udp", "127.0.0.1:0", resolver, w.Observer())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := namely.ListenResolverWithObserver("tcp", "127.0.0.1:0", resolver, w.Observer())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, "history.sqlite"), RawQuery: "mode=rw&_txlock=immediate"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE settings SET clients=clients+1"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ network, addr, name string }{{"udp", udp.Addr(), "locked-udp.example.test."}, {"tcp", tcp.Addr(), "locked-tcp.example.test."}} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		reply, e := adapter.Exchange(ctx, tc.network, tc.addr, iface, dnsutil.SetQuestion(new(dns.Msg), tc.name, dns.TypeA))
		cancel()
		if e != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("%s reply=%v err=%v", tc.network, reply, e)
		}
	}
	st := awaitStatus(t, dir, func(s stats.Status) bool { return s.State == "degraded" && s.DroppedClients == 2 })
	t.Logf("locked: clients=%d dropped clients=%d attempts=%d", *st.Clients, st.DroppedClients, st.DroppedAttempts)
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	reply, err := adapter.Exchange(ctx, "udp", udp.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "recovered.example.test.", dns.TypeA))
	cancel()
	if err != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
		t.Fatalf("recovery reply=%v err=%v", reply, err)
	}
	awaitStatus(t, dir, func(s stats.Status) bool { return s.State == "active" && *s.Clients == 1 && s.DroppedClients == 2 })
}

func TestAnalyticsCapacityAnswersA(t *testing.T) {
	dir := privatePath(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, out dns.ResponseWriter, q *dns.Msg) {
		m := dnsutil.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		_ = m.Pack()
		_, _ = io.Copy(out, m)
	})}
	go upstream.ListenAndServe()
	defer upstream.Shutdown(context.Background())
	w, err := stats.Start(context.Background(), dir, stats.Options{DiskBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	iface := "lo"
	if runtime.GOOS == "darwin" {
		iface = "lo0"
	}
	s := listen(t, w, namely.ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface})
	defer s.Close()
	start := time.Now()
	for i := 0; i < 1400; i++ {
		name := fmt.Sprintf("%04d.%s.%s.%s.example.test.", i, strings.Repeat("a", 61), strings.Repeat("b", 61), strings.Repeat("c", 61))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		reply, e := adapter.Exchange(ctx, "udp", s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA))
		cancel()
		if e != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("query %d: reply=%v error=%v", i, reply, e)
		}
	}
	// Wait for the bounded writer queue to drain, including batches
	// that exhaust the write deadline on a loaded race-test runner.
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var st stats.Status
	for {
		st, err = stats.ReadStatus(ctx, dir, time.Now())
		if err == nil && st.DroppedClients > 0 && *st.Clients+st.DroppedClients == 1400 {
			break
		}
		select {
		case <-ctx.Done():
			detail, _ := json.Marshal(st)
			t.Fatalf("capacity accounting did not reconcile: %s (%v)", detail, err)
		case <-ticker.C:
		}
	}
	t.Logf("capacity: duration=%s clients=%d dropped_clients=%d dropped_attempts=%d budget=%d", time.Since(start), *st.Clients, st.DroppedClients, st.DroppedAttempts, *st.DiskBytes)
	var size int64
	for _, name := range []string{"history.sqlite", "history.sqlite-journal"} {
		if info, e := os.Stat(filepath.Join(dir, name)); e == nil {
			size += info.Size()
		} else if !os.IsNotExist(e) {
			t.Fatal(e)
		}
	}
	if size > 1<<20 {
		t.Fatalf("SQLite files exceed budget: %d", size)
	}
	t.Logf("capacity SQLite bytes=%d", size)
	if err := stats.Clear(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	reply, err := adapter.Exchange(ctx, "udp", s.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "recovered.example.test.", dns.TypeA))
	cancel()
	if err != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
		t.Fatalf("recovery reply=%v error=%v", reply, err)
	}
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 && s.DroppedClients == 0 })
}
