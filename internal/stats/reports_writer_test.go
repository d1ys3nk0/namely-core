package stats

import (
	"context"
	"database/sql"
	"testing"
	"time"

	namely "github.com/d1ys3nk0/namely-core"
)

func TestReportWriterTraceAcrossExpiry(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	retention := Retention{Events: 24 * time.Hour, Hourly: 48 * time.Hour, Daily: 96 * time.Hour}
	for i, name := range []string{"www.example.co.uk", "a.site.github.io", "node.intranet"} {
		e := namely.Observation{Kind: namely.ObservationClient, Timestamp: base.Add(12*time.Hour + 15*time.Minute), Name: name, Type: 1, Transport: "udp", Cache: []string{"hit", "joined", "miss"}[i], Result: "answer", Elapsed: time.Duration(100+i*100) * time.Nanosecond}
		if err = insertEvent(ctx, tx, e, base.Add(13*time.Hour), retention); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.Exec(`INSERT INTO coverage(start_ns,end_ns,clean) VALUES(?,?,1)`, base.UnixNano(), base.Add(120*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		hours   int
		count   uint64
		partial bool
	}{{13, 3, false}, {38, 3, false}, {62, 3, false}, {110, 0, true}} {
		now := base.Add(time.Duration(tc.hours) * time.Hour)
		snap := Snapshot{Tx: tx, Now: now, EventCutoff: now.Add(-retention.Events), HourCutoff: now.Add(-retention.Hourly), DayCutoff: now.Add(-retention.Daily)}
		report, err := Summarize(ctx, snap, base, Selector{}, "domain", 10)
		if err != nil {
			t.Fatalf("%dh: %v", tc.hours, err)
		}
		if report.Metrics.Queries != tc.count || report.Partial != tc.partial {
			t.Fatalf("%dh: %+v", tc.hours, report)
		}
		if tc.count > 0 {
			if report.Metrics.DistinctHosts != 3 || report.Metrics.HitRate == nil || *report.Metrics.HitRate != 1.0/3.0 || len(report.Groups) != 3 {
				t.Fatalf("%dh: %+v", tc.hours, report)
			}
			if report.Groups[0].Key != "example.co.uk" || report.Groups[1].Key != "node.intranet" || report.Groups[2].Key != "site.github.io" {
				t.Fatalf("tie order: %+v", report.Groups)
			}
			keys := map[string]bool{}
			for _, g := range report.Groups {
				keys[g.Key] = true
			}
			for _, key := range []string{"example.co.uk", "site.github.io", "node.intranet"} {
				if !keys[key] {
					t.Fatalf("%dh missing %q: %+v", tc.hours, key, report.Groups)
				}
			}
		}
	}
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 3, 8, 1, 30, 0, 0, zone)
	end := time.Date(2026, 3, 8, 3, 30, 0, 0, zone)
	snap := Snapshot{Tx: tx, Now: end, EventCutoff: end.Add(-24 * time.Hour), HourCutoff: end.Add(-48 * time.Hour), DayCutoff: end.Add(-96 * time.Hour)}
	r, err := Summarize(ctx, snap, start, Selector{}, "", 10)
	if err != nil || !r.RequestedStart.Equal(time.Date(2026, 3, 8, 6, 30, 0, 0, time.UTC)) || !r.RequestedEnd.Equal(time.Date(2026, 3, 8, 7, 30, 0, 0, time.UTC)) || len(r.Gaps) != 1 || !r.Gaps[0].Start.Equal(r.RequestedStart) || !r.Gaps[0].End.Equal(r.RequestedEnd) {
		t.Fatalf("DST window: %+v %v", r, err)
	}
}
