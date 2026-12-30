package stats_test

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
	"github.com/d1ys3nk0/namely-core/internal/stats"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

func privatePath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("analytics store is supported on Darwin and Linux")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "stats")
}

func listen(t *testing.T, w *stats.Writer, opts namely.ResolveOptions) *namely.PolicyServer {
	t.Helper()
	profile, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := namely.ListenResolverWithObserver("udp", "127.0.0.1:0", namely.NewResolver(profile, opts), w.Observer())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func exchange(addr, name string, typ uint16) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	iface := "lo"
	if runtime.GOOS == "darwin" {
		iface = "lo0"
	}
	return adapter.Exchange(ctx, "udp", addr, iface, dnsutil.SetQuestion(new(dns.Msg), name, typ))
}

func query(t *testing.T, addr, name string) {
	t.Helper()
	reply, err := exchange(addr, name, dns.TypeTXT)
	if err != nil || reply.Rcode != dns.RcodeServerFailure {
		t.Fatalf("DNS reply for %s: %+v %v", name, reply, err)
	}
}

func awaitStatus(t *testing.T, dir string, until func(stats.Status) bool) stats.Status {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		status, err := stats.ReadStatus(context.Background(), dir, time.Now())
		if err == nil && until(status) {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected status %+v: %v", status, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOfflineExpiryAndStartupPruning(t *testing.T) {
	dir := privatePath(t)
	ctx := context.Background()
	var advance atomic.Int64
	start := time.Now().UTC()
	retention := stats.Retention{Events: time.Second, Hourly: 2 * time.Hour, Daily: 48 * time.Hour}
	opts := stats.Options{Retention: retention, Clock: func() time.Time { return start.Add(time.Duration(advance.Load())) }}
	w, err := stats.Start(ctx, dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	s := listen(t, w, namely.ResolveOptions{})
	for _, name := range []string{"www.alpha.example.test.", "www.site.github.io.", "www.example.co.uk."} {
		query(t, s.Addr(), name)
	}
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 3 })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	err = stats.ReadSnapshot(ctx, dir, start, func(ctx context.Context, snap stats.Snapshot) error {
		rows, err := snap.Tx.QueryContext(ctx, `SELECT domain FROM events WHERE ts_ns>=? ORDER BY id`, snap.EventCutoff.UnixNano())
		if err != nil {
			return err
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var domain string
			if err := rows.Scan(&domain); err != nil {
				return err
			}
			got = append(got, domain)
		}
		if strings.Join(got, ",") != "www.alpha.example.test,site.github.io,example.co.uk" {
			return fmt.Errorf("registered domains: %v", got)
		}
		var daily, hourly, histogram int
		err = snap.Tx.QueryRowContext(ctx, `SELECT (SELECT sum(count) FROM rollups WHERE tier='day'),
 (SELECT sum(count) FROM rollups WHERE tier='hour'),(SELECT sum(count) FROM latency)`).Scan(&daily, &hourly, &histogram)
		if err == nil && (daily != 3 || hourly != 3 || histogram != 6) {
			return fmt.Errorf("rollup counts: daily %d hourly %d histogram %d", daily, hourly, histogram)
		}
		return errors.Join(err, rows.Err())
	})
	if err != nil {
		t.Fatal(err)
	}
	advance.Store(int64(2 * time.Second))
	status, err := stats.ReadStatus(ctx, dir, opts.Clock())
	if err != nil || *status.RetainedClients != 0 || *status.Clients != 3 || *status.Retention != retention {
		t.Fatalf("offline expiry: %+v %v", status, err)
	}
	advance.Store(int64(72 * time.Hour))
	opts.Retention = stats.Retention{Events: 96 * time.Hour, Hourly: 120 * time.Hour, Daily: 144 * time.Hour}
	w, err = stats.Start(ctx, dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	err = stats.ReadSnapshot(ctx, dir, opts.Clock(), func(ctx context.Context, snap stats.Snapshot) error {
		// Physical deletion is checked independently of read-time cutoffs.
		var rows int
		err := snap.Tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM events)
 +(SELECT count(*) FROM rollups)+(SELECT count(*) FROM latency)`).Scan(&rows)
		if err == nil && rows != 0 {
			t.Fatalf("expired records still on the SQLite tables: %d", rows)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestClearPreservesReceiptsAfterAcknowledgement(t *testing.T) {
	dir := privatePath(t)
	ctx := context.Background()
	w, err := stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if w != nil {
			_ = w.Close()
		}
	}()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, out dns.ResponseWriter, q *dns.Msg) {
		entered <- struct{}{}
		<-release
		m := dnsutil.SetReply(q)
		_ = m.Pack()
		_, _ = io.Copy(out, m)
	})}
	go upstream.ListenAndServe()
	defer func() {
		close(release)
		stop, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		upstream.Shutdown(stop)
	}()
	iface := "lo"
	if runtime.GOOS == "darwin" {
		iface = "lo0"
	}
	s := listen(t, w, namely.ResolveOptions{PublicInterface: iface, PublicEndpoint: pc.LocalAddr().String()})
	defer s.Close()
	late := make(chan error, 1)
	go func() {
		reply, err := exchange(s.Addr(), "inflight.example.test.", dns.TypeA)
		if err == nil && reply.Rcode != dns.RcodeSuccess {
			err = fmt.Errorf("in-flight DNS rcode %d", reply.Rcode)
		}
		late <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("in-flight DNS did not reach upstream")
	}
	// Complete one ordinary query and one malformed receipt before clear.
	query(t, s.Addr(), "prior.example.test.")
	conn, err := net.Dial("udp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Write([]byte{0, 0, 3})
	_ = conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	awaitStatus(t, dir, func(s stats.Status) bool {
		return *s.Clients == 1 && *s.Exchanges == 1 && s.Malformed == 1
	})
	// This response can be in an active transaction or the pending queue.
	query(t, s.Addr(), "queued.example.test.")
	if err := stats.Clear(ctx, dir); err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "new.example.test.")
	release <- struct{}{}
	if err := <-late; err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w = nil
	w, err = stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	status, err := stats.ReadStatus(ctx, dir, time.Now())
	if err != nil || status.Generation != 2 || *status.Clients != 1 || *status.Exchanges != 0 || status.Malformed != 0 ||
		status.DroppedClients != 0 || status.DroppedAttempts != 0 {
		t.Fatalf("post-clear status: %+v %v", status, err)
	}
	err = stats.ReadSnapshot(ctx, dir, time.Now(), func(ctx context.Context, snap stats.Snapshot) error {
		var name string
		if err := snap.Tx.QueryRowContext(ctx, "SELECT name FROM events").Scan(&name); err != nil {
			return err
		}
		if name != "new.example.test" {
			t.Fatalf("unexpected retained name after clear: %s", name)
		}
		var unrelated int
		if err := snap.Tx.QueryRowContext(ctx, "SELECT count(*) FROM rollups WHERE name <> ?", name).Scan(&unrelated); err != nil {
			return err
		}
		if unrelated != 0 {
			t.Fatalf("pre-clear rollups resurfaced: %d", unrelated)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStoreRefusesUnsafePaths(t *testing.T) {
	tests := map[string]func(*testing.T, string){
		"shared writable parent": func(t *testing.T, dir string) {
			if err := os.Chmod(filepath.Dir(dir), 0777); err != nil {
				t.Fatal(err)
			}
		},
		"public directory": func(t *testing.T, dir string) {
			if err := os.Mkdir(dir, 0755); err != nil {
				t.Fatal(err)
			}
		},
		"symlink directory": func(t *testing.T, dir string) {
			if err := os.Symlink(filepath.Dir(dir), dir); err != nil {
				t.Fatal(err)
			}
		},
		"symlink journal": func(t *testing.T, dir string) {
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "outside"), filepath.Join(dir, "history.sqlite-journal")); err != nil {
				t.Fatal(err)
			}
		},
		"public side file": func(t *testing.T, dir string) {
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "history.sqlite-journal")
			if err := os.WriteFile(p, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0644); err != nil {
				t.Fatal(err)
			}
		},
		"hardlinked database": func(t *testing.T, dir string) {
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			other := filepath.Join(filepath.Dir(dir), "other")
			if err := os.WriteFile(other, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(other, filepath.Join(dir, "history.sqlite")); err != nil {
				t.Fatal(err)
			}
		},
		"access ACL": func(t *testing.T, dir string) {
			if runtime.GOOS != "darwin" {
				t.Skip("Darwin extended ACL")
			}
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("/bin/chmod", "+a", "everyone allow list,search", dir).CombinedOutput(); err != nil {
				t.Fatalf("adding ACL: %v %s", err, out)
			}
		},
	}
	for name, prepare := range tests {
		t.Run(name, func(t *testing.T) {
			dir := privatePath(t)
			prepare(t, dir)
			w, err := stats.Start(context.Background(), dir, stats.Options{})
			if err == nil {
				_ = w.Close()
				t.Fatal("analytics accepted an unsafe path")
			}
			_, err = stats.ReadStatus(context.Background(), dir, time.Now())
			if err == nil {
				t.Fatal("status accepted an unsafe path")
			}
		})
	}
}

func TestLockedDatabaseRecordsLossAndLeavesDNSResponsive(t *testing.T) {
	dir := privatePath(t)
	ctx := context.Background()
	w, err := stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, "history.sqlite"), RawQuery: "mode=rw&_txlock=immediate"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE settings SET clients=clients+1"); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	journal := false
	for _, file := range files {
		info, err := file.Info()
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("unsafe file mode for %s: %v %v", file.Name(), info, err)
		}
		journal = journal || file.Name() == "history.sqlite-journal"
	}
	if !journal {
		t.Fatal("fixture did not create an actual SQLite rollback journal")
	}
	query(t, s.Addr(), "database-locked.example.test.")
	status := awaitStatus(t, dir, func(s stats.Status) bool {
		return s.State == "degraded" && s.DroppedClients == 1
	})
	if status.LossStart == nil || status.LossEnd == nil || *status.Clients != 0 {
		t.Fatalf("storage loss scope: %+v", status)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "recovered.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return s.State == "active" && *s.Clients == 1 && s.DroppedClients == 1 })
}

func TestSQLiteBudgetSuspendsBatchesWithoutBlockingDNS(t *testing.T) {
	dir := privatePath(t)
	ctx := context.Background()
	const budget = 1 << 20
	w, err := stats.Start(ctx, dir, stats.Options{DiskBytes: budget})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	for i := 0; i < 1400; i++ {
		name := fmt.Sprintf("%04d.%s.%s.%s.example.test.", i, strings.Repeat("a", 61), strings.Repeat("b", 61), strings.Repeat("c", 61))
		query(t, s.Addr(), name)
	}
	status := awaitStatus(t, dir, func(s stats.Status) bool {
		return s.DroppedClients > 0 && *s.Clients+s.DroppedClients == 1400
	})
	if *status.DiskBytes != budget || *status.Clients == 0 {
		t.Fatalf("budget or committed counts: %+v", status)
	}
	var size int64
	for _, file := range []string{"history.sqlite", "history.sqlite-journal"} {
		info, err := os.Stat(filepath.Join(dir, file))
		if err == nil {
			size += info.Size()
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if size > budget {
		t.Fatalf("SQLite exceeded its budget: %d bytes", size)
	}
	if err := stats.Clear(ctx, dir); err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "recording-resumed.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 && s.DroppedClients == 0 })
}

func TestAnalyticsWriterProcess(t *testing.T) {
	dir := os.Getenv("NAMELY_TEST_WRITER_DIR")
	if dir == "" {
		return
	}
	ctx := context.Background()
	opts := stats.Options{}
	var waiting chan struct{}
	if os.Getenv("NAMELY_TEST_PAUSE_WRITER") == "1" {
		waiting = make(chan struct{})
		initialized := false
		opts.Clock = func() time.Time {
			if initialized {
				close(waiting)
				// Pause the real writer before persisting coverage and
				// publishing health. The fixture controls receipt adoption.
				select {}
			}
			initialized = true
			return time.Now()
		}
	}
	w, err := stats.Start(ctx, dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	s := listen(t, w, namely.ResolveOptions{})
	if waiting != nil {
		<-waiting
	}
	fmt.Fprintln(os.Stdout, s.Addr())
	if waiting != nil {
		deadline := time.Now().Add(4 * time.Second)
		for w.Observer().Counters().Generation == 1 {
			err := stats.ReadSnapshot(ctx, dir, time.Now(), func(_ context.Context, snapshot stats.Snapshot) error {
				w.Observer().AdvanceGeneration(snapshot.Generation)
				return nil
			})
			if err != nil || time.Now().After(deadline) {
				t.Fatalf("wait for next generation: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		fmt.Fprintln(os.Stdout, "adopted")
		select {
		case event := <-w.Observer().Events():
			if event.Generation != 2 || event.Name != "uncommitted.example.test" {
				t.Fatalf("unexpected post-clear observation: %+v", event)
			}
			fmt.Fprintln(os.Stdout, "receipt accepted")
		case <-time.After(4 * time.Second):
			t.Fatal("no post-clear receipt")
		}
	}
	// Remain live until the parent simulates an unclean termination.
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestClearRecordsUnknownGapWhenWriterDiesBeforeAcknowledgement(t *testing.T) {
	dir := privatePath(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAnalyticsWriterProcess$")
	cmd.Env = append(os.Environ(), "NAMELY_TEST_WRITER_DIR="+dir, "NAMELY_TEST_PAUSE_WRITER=1")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	lines := bufio.NewReader(stdout)
	readLine := func() string {
		t.Helper()
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatalf("writer fixture: %v, output %q", err, line)
		}
		return strings.TrimSpace(line)
	}
	addr := readLine()
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatalf("writer did not start: %q", addr)
	}
	cleared := make(chan error, 1)
	go func() { cleared <- stats.Clear(ctx, dir) }()
	if got := readLine(); got != "adopted" {
		t.Fatalf("writer adoption: %q", got)
	}
	receiptStart := time.Now()
	query(t, addr, "uncommitted.example.test.")
	if got := readLine(); got != "receipt accepted" {
		t.Fatalf("writer observation: %q", got)
	}
	receiptEnd := time.Now()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	waited = true
	if err := <-cleared; err != nil {
		t.Fatal(err)
	}
	checkGap := func() {
		t.Helper()
		s, err := stats.ReadStatus(ctx, dir, time.Now())
		if err != nil || s.State != "stopped" || s.Generation != 2 || *s.Clients != 0 ||
			!s.UnknownGap || s.UnknownSince == nil || s.UnknownThrough == nil ||
			s.UnknownSince.After(receiptStart) || s.UnknownThrough.Before(receiptEnd) {
			t.Fatalf("acknowledgement loss interval: %+v %v", s, err)
		}
	}
	checkGap()
	w, err := stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	checkGap()
	if err := stats.Clear(ctx, dir); err != nil {
		t.Fatal(err)
	}
	s, err := stats.ReadStatus(ctx, dir, time.Now())
	if err != nil || s.Generation != 3 || s.UnknownGap {
		t.Fatalf("offline clear should reset gap metadata: %+v %v", s, err)
	}
}

func TestCompetingProcessClearAndUncleanRestart(t *testing.T) {
	dir := privatePath(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAnalyticsWriterProcess$")
	cmd.Env = append(os.Environ(), "NAMELY_TEST_WRITER_DIR="+dir)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSpace(line)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatalf("writer did not start: %s", line)
	}
	if competing, err := stats.Start(ctx, dir, stats.Options{}); err == nil {
		_ = competing.Close()
		t.Fatal("store admitted two writer processes")
	}
	query(t, addr, "before-process-clear.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 })
	if err := stats.Clear(ctx, dir); err != nil {
		t.Fatal(err)
	}
	query(t, addr, "after-process-clear.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return s.Generation == 2 && *s.Clients == 1 })
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	waited = true
	status, err := stats.ReadStatus(ctx, dir, time.Now())
	if status.State != "stale" || !status.UnknownGap {
		t.Fatalf("status after kill: %+v %v", status, err)
	}
	if err != nil {
		// If killed during a transaction, read-only status can report the
		// crash while the hot journal still awaits a writable restart.
		var sqliteErr *sqlite.Error
		if !errors.As(err, &sqliteErr) || sqliteErr.Code() != sqlite3.SQLITE_READONLY_ROLLBACK || status.Clients != nil {
			t.Fatalf("unexpected partial status after kill: %+v %v", status, err)
		}
	} else if status.Clients == nil || *status.Clients != 1 {
		t.Fatalf("unexpected committed count after kill: %+v", status)
	}
	w, err := stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	status, err = stats.ReadStatus(ctx, dir, time.Now())
	if err != nil || status.Generation != 2 || !status.UnknownGap || status.UnknownSince == nil || *status.Clients != 1 {
		t.Fatalf("status after restart: %+v %v", status, err)
	}
}

func TestStoreStartsPrivateAndReopens(t *testing.T) {
	dir := privatePath(t)
	ctx := context.Background()
	writer, err := stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	status, err := stats.ReadStatus(ctx, dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status.Generation != 1 || status.State != "stopped" {
		t.Fatalf("unexpected status %+v", status)
	}
}

func TestOfflineDegradedStatusPreservesKnownLoss(t *testing.T) {
	dir := privatePath(t)
	ctx := context.Background()
	w, err := stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Represent the last successful health publication of an exited writer.
	health := fmt.Sprintf(`{"generation":1,"state":"degraded","health_updated_utc":%q,"dropped_clients":7,"dropped_attempts":3}`, time.Now().UTC().Format(time.RFC3339Nano))
	if err := os.WriteFile(filepath.Join(dir, "health.json"), []byte(health), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := stats.ReadStatus(ctx, dir, time.Now())
	if err != nil || got.State != "stale" || got.Active || !got.UnknownGap || got.DroppedClients != 7 || got.DroppedAttempts != 3 {
		t.Fatalf("status: %+v %v", got, err)
	}
}

func TestCloseContextBoundsWaitAndWriterEventuallyUnlocks(t *testing.T) {
	dir := privatePath(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	w, err := stats.Start(context.Background(), dir, stats.Options{Clock: func() time.Time {
		if calls.Add(1) == 2 {
			close(entered)
			<-release
		}
		return time.Now()
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("writer did not enter stall")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := w.CloseContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close error: %v", err)
	}
	close(release)
	awaitStatus(t, dir, func(s stats.Status) bool { return !s.Active && s.State == "stopped" })
}
