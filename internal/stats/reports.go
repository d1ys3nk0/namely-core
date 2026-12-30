package stats

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"
)

// ReportFilter selects client observations before aggregation.
type ReportFilter = Selector

type ReportInterval struct {
	Start     time.Time `json:"start_utc"`
	End       time.Time `json:"end_utc"`
	Precision string    `json:"precision"`
}
type ReportMetrics struct {
	Failures      uint64   `json:"failures"`
	Queries       uint64   `json:"queries"`
	DistinctHosts int      `json:"distinct_hostnames"`
	HitRate       *float64 `json:"hit_rate"`
	FailureRate   *float64 `json:"failure_rate"`
	MedianNS      *int64   `json:"median_latency_lower_bound_ns"`
	P95NS         *int64   `json:"p95_latency_lower_bound_ns"`
}
type ReportGroup struct {
	Key     string        `json:"key"`
	Metrics ReportMetrics `json:"metrics"`
	First   *time.Time    `json:"first_seen_utc"`
	Last    *time.Time    `json:"last_seen_utc"`
}
type Report struct {
	SchemaVersion  int                      `json:"schema_version"`
	Hostname       string                   `json:"hostname,omitempty"`
	GroupBy        string                   `json:"group_by,omitempty"`
	RequestedStart time.Time                `json:"requested_start_utc"`
	RequestedEnd   time.Time                `json:"requested_end_utc"`
	Coverage       []ReportInterval         `json:"coverage"`
	Gaps           []ReportInterval         `json:"gaps"`
	Partial        bool                     `json:"partial"`
	First          *time.Time               `json:"first_seen_utc"`
	Last           *time.Time               `json:"last_seen_utc"`
	Metrics        ReportMetrics            `json:"metrics"`
	DailyAverage   *float64                 `json:"daily_average"`
	Timeline       []ReportGroup            `json:"timeline"`
	Groups         []ReportGroup            `json:"groups"`
	Breakdowns     map[string][]ReportGroup `json:"breakdowns,omitempty"`
}
type reportRow struct {
	name, domain, route, network, cache, result string
	qtype                                       int
	public, failed                              bool
	rcode                                       int
	count                                       uint64
	first, last                                 int64
	bins                                        map[int64]uint64
}
type reportAccumulator struct {
	count, hits, classified, failures uint64
	hosts                             map[string]bool
	bins                              map[int64]uint64
	first, last                       int64
}

func (a *reportAccumulator) add(r reportRow) {
	if a.hosts == nil {
		a.hosts = map[string]bool{}
		a.bins = map[int64]uint64{}
	}
	a.count += r.count
	a.hosts[r.name] = true
	if r.cache == "hit" {
		a.hits += r.count
	}
	if r.cache == "hit" || r.cache == "miss" || r.cache == "joined" {
		a.classified += r.count
	}
	if r.failed || (r.rcode != 0 && r.rcode != 3) {
		a.failures += r.count
	}
	for b, n := range r.bins {
		a.bins[b] += n
	}
	if a.first == 0 || r.first < a.first {
		a.first = r.first
	}
	if r.last > a.last {
		a.last = r.last
	}
}
func (a *reportAccumulator) metrics() ReportMetrics {
	m := ReportMetrics{Queries: a.count, Failures: a.failures, DistinctHosts: len(a.hosts)}
	if a.classified > 0 {
		v := float64(a.hits) / float64(a.classified)
		m.HitRate = &v
	}
	if a.count > 0 {
		v := float64(a.failures) / float64(a.count)
		m.FailureRate = &v
	}
	m.MedianNS = a.quantile(50)
	m.P95NS = a.quantile(95)
	return m
}
func (a *reportAccumulator) quantile(p uint64) *int64 {
	var total uint64
	keys := make([]int64, 0, len(a.bins))
	for k, n := range a.bins {
		keys = append(keys, k)
		total += n
	}
	if total == 0 {
		return nil
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	target := (total*p + 99) / 100
	var n uint64
	for _, k := range keys {
		n += a.bins[k]
		if n >= target {
			v := k
			return &v
		}
	}
	return nil
}
func (a *reportAccumulator) group(k string) ReportGroup {
	g := ReportGroup{Key: k, Metrics: a.metrics()}
	if a.count > 0 {
		f, l := time.Unix(0, a.first).UTC(), time.Unix(0, a.last).UTC()
		g.First = &f
		g.Last = &l
	}
	return g
}
func reportNetwork(r reportRow) string {
	if r.public {
		return "public"
	}
	if r.network == "" {
		return "none"
	}
	return "private:" + r.network
}
func reportKey(r reportRow, mode string) string {
	switch mode {
	case "host":
		return r.name
	case "domain":
		return r.domain
	case "route":
		if r.route == "" {
			return "none"
		}
		return "route:" + r.route
	case "network":
		return reportNetwork(r)
	case "type":
		return fmt.Sprint(r.qtype)
	case "cache":
		if r.cache == "" {
			return "none"
		}
		return r.cache
	case "result":
		if r.result == "other" {
			return fmt.Sprintf("other:%d", r.rcode)
		}
		return r.result
	}
	return ""
}
func reportGroups(m map[string]*reportAccumulator) []ReportGroup {
	out := make([]ReportGroup, 0, len(m))
	for k, a := range m {
		out = append(out, a.group(k))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Metrics.Queries != out[j].Metrics.Queries {
			return out[i].Metrics.Queries > out[j].Metrics.Queries
		}
		return out[i].Key < out[j].Key
	})
	return out
}
func addReportGroup(m map[string]*reportAccumulator, k string, r reportRow) {
	if m[k] == nil {
		m[k] = &reportAccumulator{}
	}
	m[k].add(r)
}

// Summarize reads disjoint retained data from a single snapshot. Intervals not
// representable by retained events or whole UTC buckets are reported as gaps.
func Summarize(ctx context.Context, s Snapshot, since time.Time, f ReportFilter, group string, limit int) (Report, error) {
	if _, _, err := f.Where(); err != nil {
		return Report{}, err
	}
	since = since.UTC()
	end := s.Now.UTC()
	out := Report{SchemaVersion: 1, RequestedStart: since, RequestedEnd: end, Coverage: []ReportInterval{}, Gaps: []ReportInterval{}, Timeline: []ReportGroup{}, Groups: []ReportGroup{}, Breakdowns: map[string][]ReportGroup{}}
	out.GroupBy = group
	if !since.Before(end) {
		return out, fmt.Errorf("start must precede end")
	}
	if group != "" && group != "host" && group != "domain" && group != "route" && group != "network" {
		return out, fmt.Errorf("invalid report grouping %q", group)
	}
	// Coverage describes actual writer intervals, not merely retention bounds.
	rows, err := s.Tx.QueryContext(ctx, `SELECT start_ns,end_ns FROM coverage WHERE end_ns>? AND start_ns<? ORDER BY start_ns`, since.UnixNano(), end.UnixNano())
	if err != nil {
		return out, err
	}
	var covered [][2]int64
	for rows.Next() {
		var a, b int64
		if err = rows.Scan(&a, &b); err != nil {
			rows.Close()
			return out, err
		}
		a = max(a, since.UnixNano())
		b = min(b, end.UnixNano())
		if b > a {
			if len(covered) > 0 && a <= covered[len(covered)-1][1] {
				covered[len(covered)-1][1] = max(b, covered[len(covered)-1][1])
			} else {
				covered = append(covered, [2]int64{a, b})
			}
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()
	type slice struct {
		a, b int64
		tier string
	}
	var slices []slice
	cursor := since.UnixNano()
	stop := end.UnixNano()
	event := s.EventCutoff.UnixNano()
	hour := s.HourCutoff.UnixNano()
	day := s.DayCutoff.UnixNano()
	// Select disjoint ranges backwards, retaining partial buckets only when
	// their recorded extrema prove that the discarded edges contain no data.
	pos := stop
	scanStart := max(cursor, day)
	for pos > scanStart {
		if pos > event {
			a := max(scanStart, event, time.Unix(0, pos-1).UTC().Truncate(time.Hour).UnixNano())
			slices = append(slices, slice{a, pos, "event"})
			pos = a
			continue
		}
		picked := false
		for _, t := range []struct {
			name          string
			width, cutoff int64
		}{{"hour", int64(time.Hour), hour}, {"day", int64(24 * time.Hour), day}} {
			bucket := time.Unix(0, pos-1).UTC().Truncate(time.Duration(t.width)).UnixNano()
			if bucket < t.cutoff {
				continue
			}
			a := max(scanStart, bucket)
			var first, last sql.NullInt64
			if err := s.Tx.QueryRowContext(ctx, `SELECT min(first_ns),max(last_ns) FROM rollups WHERE tier=? AND bucket_ns=?`, t.name, bucket).Scan(&first, &last); err != nil {
				return out, err
			}
			if (a == bucket && pos == bucket+t.width) || (!first.Valid || (first.Int64 >= a && last.Int64 < pos)) {
				slices = append(slices, slice{a, pos, t.name})
				pos = a
				picked = true
				break
			}
		}
		if !picked {
			next := time.Unix(0, pos-1).UTC().Truncate(time.Hour).UnixNano()
			pos = max(scanStart, next)
		}
	}
	sort.Slice(slices, func(i, j int) bool { return slices[i].a < slices[j].a })
	var total reportAccumulator
	groups := map[string]*reportAccumulator{}
	breaks := map[string]map[string]*reportAccumulator{}
	for _, k := range []string{"type", "route", "network", "cache", "result"} {
		breaks[k] = map[string]*reportAccumulator{}
	}
	var usable [][2]int64
	for _, sl := range slices {
		var intersections [][2]int64
		for _, c := range covered {
			a, b := max(sl.a, c[0]), min(sl.b, c[1])
			if a >= b {
				continue
			}
			intersections = append(intersections, [2]int64{a, b})
			usable = append(usable, [2]int64{a, b})
			out.Coverage = append(out.Coverage, ReportInterval{time.Unix(0, a).UTC(), time.Unix(0, b).UTC(), sl.tier})
		}
		if len(intersections) == 0 {
			continue
		}
		var timeline reportAccumulator
		ranges := intersections
		if sl.tier != "event" {
			ranges = [][2]int64{{sl.a, sl.b}}
		}
		for _, interval := range ranges {
			a, b := interval[0], interval[1]
			bucket := a
			if sl.tier == "hour" {
				bucket = time.Unix(0, a).UTC().Truncate(time.Hour).UnixNano()
			}
			if sl.tier == "day" {
				bucket = time.Unix(0, a).UTC().Truncate(24 * time.Hour).UnixNano()
			}
			rr, e := readReportRows(ctx, s.Tx, sl.tier, bucket, b, f)
			if e != nil {
				return out, e
			}
			for _, r := range rr {
				total.add(r)
				timeline.add(r)
				if group != "" {
					addReportGroup(groups, reportKey(r, group), r)
				}
				for k, m := range breaks {
					addReportGroup(m, reportKey(r, k), r)
				}
			}
		}
		out.Timeline = append(out.Timeline, timeline.group(time.Unix(0, sl.a).UTC().Format(time.RFC3339Nano)))
	}
	pos = cursor
	var duration int64
	for _, c := range usable {
		if c[0] > pos {
			out.Gaps = append(out.Gaps, ReportInterval{time.Unix(0, pos).UTC(), time.Unix(0, c[0]).UTC(), "unavailable"})
		}
		pos = max(pos, c[1])
		duration += c[1] - c[0]
	}
	if pos < stop {
		out.Gaps = append(out.Gaps, ReportInterval{time.Unix(0, pos).UTC(), end, "unavailable"})
	}
	out.Partial = len(out.Gaps) > 0
	out.Metrics = total.metrics()
	overall := total.group("")
	out.First, out.Last = overall.First, overall.Last
	if duration > 0 {
		v := float64(total.count) * float64(24*time.Hour) / float64(duration)
		out.DailyAverage = &v
	}
	out.Groups = reportGroups(groups)
	if limit > 0 && len(out.Groups) > limit {
		out.Groups = out.Groups[:limit]
	}
	for k, m := range breaks {
		out.Breakdowns[k] = reportGroups(m)
	}
	return out, nil
}
func readReportRows(ctx context.Context, tx *sql.Tx, tier string, a, b int64, f Selector) ([]reportRow, error) {
	where, args, err := f.Where()
	if err != nil {
		return nil, err
	}
	var rows *sql.Rows
	if tier == "event" {
		rows, err = tx.QueryContext(ctx, `SELECT name,domain,qtype,route,network,public,cache,result,rcode,delivery_failed,ts_ns,elapsed_ns FROM events WHERE ts_ns>=? AND ts_ns<? AND `+where, append([]any{a, b}, args...)...)
	} else {
		rows, err = tx.QueryContext(ctx, `SELECT r.name,r.domain,r.qtype,r.route,r.network,r.public,r.cache,r.result,r.rcode,r.delivery_failed,r.count,r.first_ns,r.last_ns,l.bin_ns,l.count FROM rollups r JOIN latency l ON l.rollup_id=r.id WHERE r.tier=? AND r.bucket_ns=? AND `+where, append([]any{tier, a}, args...)...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []reportRow{}
	for rows.Next() {
		var r reportRow
		var bin int64
		var n uint64
		if tier == "event" {
			err = rows.Scan(&r.name, &r.domain, &r.qtype, &r.route, &r.network, &r.public, &r.cache, &r.result, &r.rcode, &r.failed, &r.first, &bin)
			r.last = r.first
			r.count = 1
			n = 1
			bin = latencyBin(bin)
		} else {
			err = rows.Scan(&r.name, &r.domain, &r.qtype, &r.route, &r.network, &r.public, &r.cache, &r.result, &r.rcode, &r.failed, &r.count, &r.first, &r.last, &bin, &n)
			r.count = n
		}
		if err != nil {
			return nil, err
		}
		r.bins = map[int64]uint64{bin: n}
		out = append(out, r)
	}
	return out, rows.Err()
}
