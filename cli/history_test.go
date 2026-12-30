package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
	"testing"
	"time"

	"github.com/d1ys3nk0/namely-core/cli"
	"github.com/d1ys3nk0/namely-core/internal/stats"
)

func TestHistoryEmptyStoreJSON(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "stats")
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--json"}, &out, &errout, "test")
	if code != 0 {
		t.Fatalf("code %d: %s", code, errout.String())
	}
	var result struct {
		SchemaVersion int               `json:"schema_version"`
		Events        []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.SchemaVersion != 1 || result.Events == nil {
		t.Fatalf("result %s: %v", out.String(), err)
	}
}

func TestHistoryPopulatedFiltersAndOrder(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "stats")
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	// Open the existing private database to seed deterministic synthetic receipts.
	files, err := filepath.Glob(filepath.Join(dir, "*.sqlite"))
	if err != nil || len(files) != 1 {
		t.Fatalf("database: %v %v", files, err)
	}
	db, err := sql.Open("sqlite", files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ts := time.Now().UnixNano()
	for _, row := range []struct {
		name, network string
		public        bool
		rcode         int
		result        string
		failed        bool
	}{{"example.test", "public", false, 2, "servfail", false}, {"example.test", "public", true, 3, "nxdomain", false}, {"example.test", "public", false, 0, "answer", true}} {
		_, err = db.Exec(`INSERT INTO events(ts_ns,kind,name,domain,qtype,transport,route,network,public,cache,result,rcode,elapsed_ns,delivery_failed) VALUES(?, 'client', ?, 'example.test',1,'udp','route',?,?,'hit',?,?,123,?)`, ts, row.name, row.network, row.public, row.result, row.rcode, row.failed)
		if err != nil {
			t.Fatal(err)
		}
	}
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--json", "--domain", "EXAMPLE.TEST.", "--network", "private:public", "--route", "route", "--cache", "hit", "--failures", "--limit", "1"}, &out, &errout, "test")
	if code != 0 {
		t.Fatalf("%d %s", code, errout.String())
	}
	var h struct {
		Events []stats.Event `json:"events"`
	}
	if err = json.Unmarshal(out.Bytes(), &h); err != nil || len(h.Events) != 1 || !h.Events[0].DeliveryFailed {
		t.Fatalf("%s %v", out.String(), err)
	}

	out.Reset()
	errout.Reset()
	code = cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--json", "--network", "private:public"}, &out, &errout, "test")
	h.Events = nil
	if code != 0 {
		t.Fatal(errout.String())
	}
	if err = json.Unmarshal(out.Bytes(), &h); err != nil || len(h.Events) != 2 || h.Events[0].ID <= h.Events[1].ID || !h.Events[0].Timestamp.Equal(h.Events[1].Timestamp) {
		t.Fatalf("tie order: %s %v", out.String(), err)
	}
	out.Reset()
	errout.Reset()
	code = cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--network", "public"}, &out, &errout, "test")
	if code != 0 || !strings.Contains(out.String(), `network="public"`) {
		t.Fatalf("%d %s %s", code, out.String(), errout.String())
	}
}

func TestHistoryErrorsLeaveStdoutEmpty(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "stats")
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--stats-dir", dir, "--since", "0h"},
		{"--stats-dir", dir, "--limit", "0"},
		{"--stats-dir", dir, "--network", "public-name"},
		{"--stats-dir", filepath.Join(base, "missing")},
	} {
		var out, errout bytes.Buffer
		code := cli.Run(context.Background(), append([]string{"stats", "history", "--json"}, args...), &out, &errout, "test")
		if code == 0 || out.Len() != 0 || errout.Len() == 0 {
			t.Fatalf("args %v: code %d stdout %q stderr %q", args, code, out.String(), errout.String())
		}
	}
}

func TestHistoryReportsKnownLoss(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "stats")
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "health.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	if err = json.Unmarshal(data, &health); err != nil {
		t.Fatal(err)
	}
	health["dropped_clients"] = float64(3)
	health["unknown_gap"] = true
	data, err = json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--json"}, &out, &errout, "test")
	if code != 0 {
		t.Fatal(errout.String())
	}
	var result struct {
		Health struct {
			DroppedClients *uint64 `json:"dropped_clients"`
			UnknownGap     bool    `json:"unknown_gap"`
		} `json:"health"`
	}
	if err = json.Unmarshal(out.Bytes(), &result); err != nil || result.Health.DroppedClients == nil || *result.Health.DroppedClients != 3 || !result.Health.UnknownGap {
		t.Fatalf("%s: %v", out.String(), err)
	}
	out.Reset()
	errout.Reset()
	code = cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir}, &out, &errout, "test")
	if code != 0 || !strings.Contains(out.String(), "known dropped clients 3") || !strings.Contains(out.String(), "unknown gap true") {
		t.Fatalf("text %s %s", out.String(), errout.String())
	}
	health["generation"] = float64(999)
	data, err = json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errout.Reset()
	code = cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--json"}, &out, &errout, "test")
	if code != 0 {
		t.Fatal(errout.String())
	}
	result.Health.DroppedClients = nil
	result.Health.UnknownGap = false
	if err = json.Unmarshal(out.Bytes(), &result); err != nil || result.Health.DroppedClients != nil || !result.Health.UnknownGap {
		t.Fatalf("mismatched health %s %v", out.String(), err)
	}
}

func TestHistoryExpiredAndTerminalEscaping(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "stats")
	old := time.Now().Add(-48 * time.Hour)
	w, err := stats.Start(context.Background(), dir, stats.Options{Clock: func() time.Time { return old }})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "history.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, row := range []struct {
		ts   time.Time
		name string
	}{{time.Now().Add(-25 * time.Hour), "expired.test"}, {time.Now(), "unsafe\x1b[31m.test"}} {
		_, err = db.Exec(`INSERT INTO events(ts_ns,kind,name,domain,qtype,transport,route,network,public,cache,result,rcode,elapsed_ns,delivery_failed) VALUES(?, 'client', ?, ?,1,'udp','', '',0,'','answer',0,1,0)`, row.ts.UnixNano(), row.name, row.name)
		if err != nil {
			t.Fatal(err)
		}
	}
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--since", "48h"}, &out, &errout, "test")
	if code != 0 {
		t.Fatal(errout.String())
	}
	if strings.Contains(out.String(), "expired.test") || strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), `\x1b[31m`) || !strings.Contains(out.String(), "truncated true") {
		t.Fatalf("unexpected history %q", out.String())
	}
}

func TestHistoryRecordsSyntheticListenerRequest(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("analytics unsupported")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "stats")
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := namely.ListenResolverWithObserver("udp", "127.0.0.1:0", namely.NewResolver(p, namely.ResolveOptions{}), w.Observer())
	if err != nil {
		t.Fatal(err)
	}
	iface := "lo"
	if runtime.GOOS == "darwin" {
		iface = "lo0"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	reply, err := adapter.Exchange(ctx, "udp", listener.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), "Synthetic.Example.Test.", dns.TypeTXT))
	if err != nil || reply.Rcode != dns.RcodeServerFailure {
		t.Fatalf("reply %v: %v", reply, err)
	}
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir, "--json", "--domain", `\115YNTHETIC.EXAMPLE.TEST.`}, &out, &errout, "test")
	if code != 0 {
		t.Fatal(errout.String())
	}
	var result struct {
		Events []stats.Event `json:"events"`
	}
	if err = json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Events) != 1 || result.Events[0].Name != "synthetic.example.test" || result.Events[0].Rcode != dns.RcodeServerFailure {
		t.Fatalf("%s: %v", out.String(), err)
	}
}

type failingHistoryWriter struct{}

func (failingHistoryWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("output unavailable") }
func TestHistoryHumanOutputFailure(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "stats")
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	var errout bytes.Buffer
	if code := cli.Run(context.Background(), []string{"stats", "history", "--stats-dir", dir}, failingHistoryWriter{}, &errout, "test"); code == 0 || !strings.Contains(errout.String(), "output unavailable") {
		t.Fatalf("code %d: %s", code, errout.String())
	}
}
