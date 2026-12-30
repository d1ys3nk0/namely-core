package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/d1ys3nk0/namely-core/internal/stats"
)

type serveStats struct {
	path    string
	options stats.Options
	custom  bool
}

func (s *serveStats) flags(fs *flag.FlagSet) {
	fs.StringVar(&s.path, "stats-dir", "", "private analytics directory (opt-in)")
	s.options.Retention = stats.DefaultRetention()
	for _, spec := range []struct {
		name        string
		target      *time.Duration
		description string
	}{
		{"stats-retain-events", &s.options.Retention.Events, "retain query events"},
		{"stats-retain-hourly", &s.options.Retention.Hourly, "retain hourly summaries"},
		{"stats-retain-daily", &s.options.Retention.Daily, "retain daily summaries"},
	} {
		fs.Func(spec.name, spec.description+" (duration)", func(raw string) error {
			d, err := parseStatsDuration(raw)
			if err == nil {
				*spec.target = d
				s.custom = true
			}
			return err
		})
	}
	fs.Func("stats-disk-bytes", "SQLite database and journal budget in bytes", func(raw string) error {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			return errors.New("invalid positive SQLite byte budget")
		}
		s.options.DiskBytes = parsed
		s.custom = true
		return nil
	})
}

func (s serveStats) validate() error {
	if s.custom && s.path == "" {
		return errors.New("analytics settings require --stats-dir")
	}
	return s.options.Validate()
}

// parseStatsDuration supports Go durations and day counts.
func parseStatsDuration(value string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(value, "d"); ok {
		d, err := strconv.ParseInt(days, 10, 64)
		const day = 24 * time.Hour
		if err != nil || d <= 0 || d > int64(time.Duration(1<<63-1)/day) {
			return 0, errors.New("invalid positive day duration")
		}
		return time.Duration(d) * day, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, errors.New("invalid positive duration")
	}
	return d, nil
}

func runStats(ctx context.Context, args []string, out, errout io.Writer) int {
	command := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}
	name := ""
	if command == "domain" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(errout)
	dir := fs.String("stats-dir", "", "private analytics directory")
	asJSON := fs.Bool("json", false, "show output as JSON")
	var query statsQueryFlags
	if command == "history" || command == "" || command == "top" || command == "domain" {
		query.flags(fs)
	}
	if command == "watch" {
		query.filterFlags(fs)
	}
	groupBy := "host"
	if command == "top" {
		fs.StringVar(&groupBy, "group-by", "host", "host, domain, route, or network")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if command == "" && fs.NArg() == 1 {
		command = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(errout, "--stats-dir is required")
		return 2
	}
	switch command {
	case "", "top", "domain":
		return runReport(ctx, *dir, *asJSON, query, command, name, groupBy, out, errout)
	case "watch":
		if ctx.Value(processContextKey{}) == true {
			done := make(chan int, 1)
			go func() { done <- runWatch(ctx, *dir, *asJSON, query, out, errout) }()
			select {
			case code := <-done:
				return code
			case <-ctx.Done():
				return 0
			}
		}
		return runWatch(ctx, *dir, *asJSON, query, out, errout)
	case "history":
		return runHistory(ctx, *dir, *asJSON, query, out, errout)
	case "status":
		status, err := stats.ReadStatus(ctx, *dir, time.Now())
		if status.SchemaVersion != 0 {
			if *asJSON {
				if encodeErr := json.NewEncoder(out).Encode(status); err == nil {
					err = encodeErr
				}
			} else {
				printStatsStatus(out, status)
			}
		}
		if err != nil {
			fmt.Fprintln(errout, "analytics status:", err)
			return 1
		}
	case "clear":
		if *asJSON {
			fmt.Fprintln(errout, "--json applies to stats status")
			return 2
		}
		if err := stats.Clear(ctx, *dir); err != nil {
			fmt.Fprintln(errout, "analytics clear:", err)
			return 1
		}
		fmt.Fprintln(out, "analytics history cleared")
	default:
		fmt.Fprintln(errout, "usage: namely stats [top|domain|history|watch|status|clear] --stats-dir DIR")
		return 2
	}
	return 0
}

func printStatsStatus(out io.Writer, s stats.Status) {
	fmt.Fprintf(out, "writer %s\n", s.State)
	if s.Problem != "" {
		fmt.Fprintln(out, s.Problem)
	}
	if s.Retention != nil {
		fmt.Fprintf(out, "retention events %s, hourly %s, daily %s\n", s.Retention.Events, s.Retention.Hourly, s.Retention.Daily)
		fmt.Fprintf(out, "SQLite budget %d bytes\n", *s.DiskBytes)
	}
	if s.GenerationStart != nil {
		fmt.Fprintf(out, "generation %d since %s\n", s.Generation, s.GenerationStart.Format(time.RFC3339))
		fmt.Fprintf(out, "committed clients %d, exchanges %d\n", *s.Clients, *s.Exchanges)
	}
	if s.CoverageStart != nil {
		fmt.Fprintf(out, "coverage bounds %s to %s\n", s.CoverageStart.Format(time.RFC3339), s.CoverageEnd.Format(time.RFC3339))
	}
	if s.Updated != nil {
		fmt.Fprintf(out, "known malformed %d, dropped clients %d, dropped exchanges %d\n", s.Malformed, s.DroppedClients, s.DroppedAttempts)
	}
	if s.LossStart != nil {
		fmt.Fprintf(out, "known loss between %s and %s\n", s.LossStart.Format(time.RFC3339), s.LossEnd.Format(time.RFC3339))
	}
	if s.UnknownGap {
		fmt.Fprintln(out, "collection has an unmeasured gap")
	}
}
