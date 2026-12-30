package stats_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/d1ys3nk0/namely-core/internal/stats"
	_ "modernc.org/sqlite"
)

func TestReportTraceAcrossRetentionTiers(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{`CREATE TABLE coverage(start_ns INTEGER,end_ns INTEGER)`, `CREATE TABLE events(kind TEXT,ts_ns INTEGER,name TEXT,domain TEXT,qtype INTEGER,route TEXT,network TEXT,public INTEGER,cache TEXT,result TEXT,rcode INTEGER,delivery_failed INTEGER,elapsed_ns INTEGER)`, `CREATE TABLE rollups(id INTEGER,tier TEXT,bucket_ns INTEGER,kind TEXT,name TEXT,domain TEXT,qtype INTEGER,route TEXT,network TEXT,public INTEGER,cache TEXT,result TEXT,rcode INTEGER,delivery_failed INTEGER,count INTEGER,first_ns INTEGER,last_ns INTEGER)`, `CREATE TABLE latency(rollup_id INTEGER,bin_ns INTEGER,count INTEGER)`} {
		if _, err = db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	start := now.Add(-72 * time.Hour)
	if _, err = db.Exec(`INSERT INTO coverage VALUES(?,?)`, start.UnixNano(), now.UnixNano()); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO events VALUES('client',?,'a.example.test','a.example.test',1,'','public',1,'hit','answer',0,0,100)`, now.Add(-time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	hour := now.Add(-3 * time.Hour)
	day := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	for _, v := range []struct {
		id                int
		tier              string
		at                time.Time
		name, cache       string
		public            bool
		count, rcode, bin int
	}{{1, "hour", hour, "a.example.test", "joined", false, 2, 0, 200}, {2, "day", day, "b.example.test", "miss", true, 2, 2, 400}} {
		_, err = db.Exec(`INSERT INTO rollups VALUES(?,?,?,'client',?, ?,1,'','public',?,?, 'answer',?,0,?,?,?)`, v.id, v.tier, v.at.UnixNano(), v.name, v.name, v.public, v.cache, v.rcode, v.count, v.at.Add(time.Minute).UnixNano(), v.at.Add(2*time.Minute).UnixNano())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`INSERT INTO latency VALUES(?,?,?)`, v.id, v.bin, v.count); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	snap := stats.Snapshot{Tx: tx, Now: now, EventCutoff: now.Add(-2 * time.Hour), HourCutoff: time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC), DayCutoff: now.Add(-10 * 24 * time.Hour)}
	report, err := stats.Summarize(ctx, snap, start, stats.Selector{}, "network", 10)
	if err != nil {
		t.Fatal(err)
	}
	if report.Partial || report.Metrics.Queries != 5 || report.Metrics.DistinctHosts != 2 || report.Metrics.HitRate == nil || *report.Metrics.HitRate != 0.2 || report.Metrics.FailureRate == nil || *report.Metrics.FailureRate != 0.4 || report.Metrics.MedianNS == nil || *report.Metrics.MedianNS != 200 || report.Metrics.P95NS == nil || *report.Metrics.P95NS != 400 {
		t.Fatalf("report: %+v", report)
	}
	if len(report.Groups) != 2 || report.Groups[0].Key != "public" || report.Groups[0].Metrics.Queries != 3 || report.Groups[1].Key != "private:public" || report.Groups[1].Metrics.Queries != 2 {
		t.Fatalf("groups: %+v", report.Groups)
	}
	filtered, err := stats.Summarize(ctx, snap, start, stats.Selector{Domain: "A.EXAMPLE.TEST.", Network: "private:public"}, "host", 10)
	if err != nil || filtered.Metrics.Queries != 2 {
		t.Fatalf("filter: %+v %v", filtered, err)
	}
	// The daily bucket can contribute its entire count when the unrequested
	// edge is proven empty, including when the input uses a non-UTC zone.
	edge := day.Add(30 * time.Second).In(time.FixedZone("offset", -4*60*60))
	partial, err := stats.Summarize(ctx, snap, edge, stats.Selector{}, "", 10)
	if err != nil || partial.Metrics.Queries != 5 || partial.Partial {
		t.Fatalf("empty edge: %+v %v", partial, err)
	}
	partial, err = stats.Summarize(ctx, snap, day.Add(90*time.Second), stats.Selector{}, "", 10)
	if err != nil || partial.Metrics.Queries != 3 || !partial.Partial {
		t.Fatalf("unavailable edge: %+v %v", partial, err)
	}
	if _, err = tx.Exec(`UPDATE events SET route='none',result='other',rcode=4`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`UPDATE rollups SET result='other',rcode=5 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	labels, err := stats.Summarize(ctx, snap, start, stats.Selector{}, "route", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels.Groups) != 2 || labels.Groups[0].Key != "none" || labels.Groups[1].Key != "route:none" {
		t.Fatalf("routes: %+v", labels.Groups)
	}
	seen := map[string]bool{}
	for _, g := range labels.Breakdowns["result"] {
		seen[g.Key] = true
	}
	if !seen["other:4"] || !seen["other:5"] {
		t.Fatalf("result codes: %+v", labels.Breakdowns["result"])
	}
	// A stopped writer leaves a gap within the daily bucket; both recorded
	// portions still contribute once, while the gap reduces covered time.
	if _, err = tx.Exec(`DELETE FROM coverage`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`INSERT INTO coverage VALUES(?,?),(?,?)`, start.UnixNano(), day.Add(8*time.Hour).UnixNano(), day.Add(9*time.Hour).UnixNano(), now.UnixNano()); err != nil {
		t.Fatal(err)
	}
	restarted, err := stats.Summarize(ctx, snap, start, stats.Selector{}, "", 10)
	if err != nil || !restarted.Partial || restarted.Metrics.Queries != 5 || restarted.DailyAverage == nil || *restarted.DailyAverage <= 5.0/3.0 {
		t.Fatalf("restart report: %+v %v", restarted, err)
	}
}
