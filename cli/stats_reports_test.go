package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/d1ys3nk0/namely-core/cli"
	"github.com/d1ys3nk0/namely-core/internal/stats"
)

func TestReportsThroughCLI(t *testing.T) {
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
	for _, args := range [][]string{{"stats"}, {"stats", "top", "--group-by", "network"}, {"stats", "domain", "example.test"}} {
		args = append(args, "--stats-dir", dir, "--json")
		var out, errout bytes.Buffer
		code := cli.Run(context.Background(), args, &out, &errout, "test")
		if code != 0 {
			t.Fatalf("%v: %d %s", args, code, errout.String())
		}
		var report struct {
			SchemaVersion int    `json:"schema_version"`
			Hostname      string `json:"hostname"`
			GroupBy       string `json:"group_by"`
			Metrics       struct {
				Queries int `json:"queries"`
			} `json:"metrics"`
			Coverage []json.RawMessage `json:"coverage"`
		}
		if err = json.Unmarshal(out.Bytes(), &report); err != nil || report.SchemaVersion != 1 || report.Metrics.Queries != 0 || report.Coverage == nil {
			t.Fatalf("%v: %s %v", args, out.String(), err)
		}
		if len(args) > 1 && args[1] == "domain" && report.Hostname != "example.test" {
			t.Fatalf("missing hostname: %s", out.String())
		}
		if len(args) > 1 && args[1] == "top" && report.GroupBy != "network" {
			t.Fatalf("missing grouping: %s", out.String())
		}
	}
}

type failedReportWriter struct{}

func (failedReportWriter) Write([]byte) (int, error) { return 0, errors.New("output failed") }

func TestReportOutputError(t *testing.T) {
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
	if code := cli.Run(context.Background(), []string{"stats", "--stats-dir", dir}, failedReportWriter{}, &errout, "test"); code == 0 {
		t.Fatal("failed output succeeded")
	}
}

func TestReportsPopulatedCLI(t *testing.T) {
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
	files, err := filepath.Glob(filepath.Join(dir, "*.sqlite"))
	if err != nil || len(files) != 1 {
		t.Fatalf("database %v: %v", files, err)
	}
	db, err := sql.Open("sqlite", files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	ts := now.Add(-time.Minute).UnixNano()
	if _, err = db.Exec(`UPDATE coverage SET start_ns=?,end_ns=?`, now.Add(-2*time.Hour).UnixNano(), now.UnixNano()); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		name, cache string
		rcode       int
	}{{"a.example.test", "hit", 0}, {"a.example.test", "joined", 2}, {"b.example.test", "miss", 3}} {
		if _, err = db.Exec(`INSERT INTO events(ts_ns,kind,name,domain,qtype,transport,route,network,public,cache,result,rcode,elapsed_ns,delivery_failed) VALUES(?,'client',?, ?,1,'udp','', 'public',1,?,'answer',?,100,0)`, ts, v.name, v.name, v.cache, v.rcode); err != nil {
			t.Fatal(err)
		}
	}
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"stats", "top", "--stats-dir", dir, "--json", "--group-by", "host"}, &out, &errout, "test")
	if code != 0 {
		t.Fatalf("%d: %s", code, errout.String())
	}
	var report stats.Report
	if err = json.Unmarshal(out.Bytes(), &report); err != nil || report.Metrics.Queries != 3 || report.Metrics.DistinctHosts != 2 || report.Metrics.Failures != 1 || len(report.Groups) != 2 || report.Groups[0].Key != "a.example.test" {
		t.Fatalf("%s: %v", out.String(), err)
	}
	out.Reset()
	errout.Reset()
	code = cli.Run(context.Background(), []string{"stats", "domain", `\097.example.test`, "--stats-dir", dir, "--json", "--domain", "A.EXAMPLE.TEST."}, &out, &errout, "test")
	if code != 0 {
		t.Fatalf("%d: %s", code, errout.String())
	}
	if err = json.Unmarshal(out.Bytes(), &report); err != nil || report.Hostname != "a.example.test" || report.Metrics.Queries != 2 {
		t.Fatalf("%s: %v", out.String(), err)
	}
}
