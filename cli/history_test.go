package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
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
	_ = time.Second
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
		failed        bool
	}{{"example.test", "public", false, 2, false}, {"example.test", "public", true, 3, false}, {"example.test", "public", false, 0, true}} {
		_, err = db.Exec(`INSERT INTO events(ts_ns,kind,name,domain,qtype,transport,route,network,public,cache,result,rcode,elapsed_ns,delivery_failed) VALUES(?, 'client', ?, 'example.test',1,'udp','route',?,?,'hit','answer',?,123,?)`, ts, row.name, row.network, row.public, row.rcode, row.failed)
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
