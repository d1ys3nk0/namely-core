package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/d1ys3nk0/namely-core/internal/stats"
)

func runReport(ctx context.Context, dir string, asJSON bool, q statsQueryFlags, command, name, groupBy string, out, errout io.Writer) int {
	selector, err := q.selector()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 2
	}
	if command == "domain" {
		if name == "" {
			fmt.Fprintln(errout, "domain requires a hostname")
			return 2
		}
		canonical, e := stats.CanonicalHost(name)
		if e != nil {
			fmt.Fprintln(errout, e)
			return 2
		}
		if selector.Domain != "" {
			selected, e := stats.CanonicalHost(selector.Domain)
			if e != nil || selected != canonical {
				fmt.Fprintln(errout, "domain and --domain disagree")
				return 2
			}
		}
		selector.Domain = name
		name = canonical
	}
	if command == "top" {
		switch groupBy {
		case "host", "domain", "route", "network":
		default:
			fmt.Fprintln(errout, "--group-by must be host, domain, route, or network")
			return 2
		}
	} else {
		groupBy = ""
	}
	now := time.Now().UTC()
	var report stats.Report
	var generation uint64
	err = stats.ReadSnapshot(ctx, dir, now, func(ctx context.Context, s stats.Snapshot) error {
		generation = s.Generation
		var e error
		report, e = stats.Summarize(ctx, s, now.Add(-q.since), selector, groupBy, q.limit)
		return e
	})
	if err != nil {
		fmt.Fprintln(errout, "analytics report:", err)
		return 1
	}
	status, err := stats.ReadStatus(ctx, dir, now)
	if err != nil {
		fmt.Fprintln(errout, "analytics status:", err)
		return 1
	}
	if command == "domain" {
		report.Hostname = name
	}
	health := stats.HistoryHealth{State: "unknown", UnknownGap: true}
	if status.Generation == generation {
		health = stats.HistoryHealth{State: status.State, DroppedClients: status.KnownDroppedClients, DroppedAttempts: status.KnownDroppedAttempts, Malformed: status.KnownMalformed, LossStart: status.LossStart, LossEnd: status.LossEnd, UnknownGap: status.UnknownGap, UnknownSince: status.UnknownSince, UnknownThrough: status.UnknownThrough}
	}
	if asJSON {
		if err = json.NewEncoder(out).Encode(struct {
			stats.Report
			Health stats.HistoryHealth `json:"health"`
		}{report, health}); err != nil {
			fmt.Fprintln(errout, "analytics report:", err)
			return 1
		}
		return 0
	}
	checked := &reportWriter{out: out}
	out = checked
	if command == "domain" {
		fmt.Fprintf(out, "hostname %q\n", report.Hostname)
	}
	if command == "top" {
		fmt.Fprintf(out, "group by %s\n", report.GroupBy)
	}
	fmt.Fprintf(out, "requested %s to %s; partial %t\n", report.RequestedStart.Format(time.RFC3339Nano), report.RequestedEnd.Format(time.RFC3339Nano), report.Partial)
	for _, c := range report.Coverage {
		fmt.Fprintf(out, "coverage %s to %s precision=%s\n", c.Start.Format(time.RFC3339Nano), c.End.Format(time.RFC3339Nano), c.Precision)
	}
	for _, g := range report.Gaps {
		fmt.Fprintf(out, "gap %s to %s\n", g.Start.Format(time.RFC3339Nano), g.End.Format(time.RFC3339Nano))
	}
	fmt.Fprintf(out, "queries %d, distinct hostnames %d, failures %d, hit rate %s, failure rate %s, estimated median %s ns, p95 %s ns, daily average %s\n", report.Metrics.Queries, report.Metrics.DistinctHosts, report.Metrics.Failures, reportFloat(report.Metrics.HitRate), reportFloat(report.Metrics.FailureRate), reportInt(report.Metrics.MedianNS), reportInt(report.Metrics.P95NS), reportFloat(report.DailyAverage))
	if report.First != nil {
		fmt.Fprintf(out, "first %s, last %s\n", report.First.Format(time.RFC3339Nano), report.Last.Format(time.RFC3339Nano))
	}
	for _, g := range report.Groups {
		printReportGroup(out, "group", g)
	}
	for _, g := range report.Timeline {
		printReportGroup(out, "timeline", g)
	}
	if command == "domain" {
		for _, k := range []string{"type", "route", "network", "cache", "result"} {
			for _, g := range report.Breakdowns[k] {
				printReportGroup(out, k, g)
			}
		}
	}
	fmt.Fprintf(out, "health %s; unknown gap %t\n", health.State, health.UnknownGap)
	if health.DroppedClients != nil {
		fmt.Fprintf(out, "known dropped clients %d, dropped exchanges %d\n", *health.DroppedClients, *health.DroppedAttempts)
	}
	if health.LossStart != nil && health.LossEnd != nil {
		fmt.Fprintf(out, "known loss %s to %s\n", health.LossStart.Format(time.RFC3339Nano), health.LossEnd.Format(time.RFC3339Nano))
	}
	if health.UnknownSince != nil && health.UnknownThrough != nil {
		fmt.Fprintf(out, "unknown gap %s to %s\n", health.UnknownSince.Format(time.RFC3339Nano), health.UnknownThrough.Format(time.RFC3339Nano))
	}
	if checked.err != nil {
		fmt.Fprintln(errout, "analytics report:", checked.err)
		return 1
	}
	return 0
}

type reportWriter struct {
	out io.Writer
	err error
}

func (w *reportWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.out.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}
func reportFloat(v *float64) string {
	if v == nil {
		return "unavailable"
	}
	return fmt.Sprintf("%.4f", *v)
}
func reportInt(v *int64) string {
	if v == nil {
		return "unavailable"
	}
	return fmt.Sprint(*v)
}
func printReportGroup(out io.Writer, label string, g stats.ReportGroup) {
	first, last := "unavailable", "unavailable"
	if g.First != nil {
		first = g.First.Format(time.RFC3339Nano)
	}
	if g.Last != nil {
		last = g.Last.Format(time.RFC3339Nano)
	}
	fmt.Fprintf(out, "%s %q count=%d failures=%d first=%s last=%s hit_rate=%s failure_rate=%s\n", label, g.Key, g.Metrics.Queries, g.Metrics.Failures, first, last, reportFloat(g.Metrics.HitRate), reportFloat(g.Metrics.FailureRate))
}
