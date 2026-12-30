package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/d1ys3nk0/namely-core/internal/stats"
)

type statsQueryFlags struct {
	since                         time.Duration
	limit                         int
	domain, network, route, cache string
	failures                      bool
}

func (q *statsQueryFlags) flags(fs *flag.FlagSet) {
	q.since = 24 * time.Hour
	q.limit = 100
	fs.Func("since", "look back by positive duration", func(v string) error {
		d, e := parseStatsDuration(v)
		if e == nil {
			q.since = d
		}
		return e
	})
	fs.IntVar(&q.limit, "limit", 100, "maximum rows")
	q.filterFlags(fs)
}
func (q *statsQueryFlags) filterFlags(fs *flag.FlagSet) {
	if q.limit == 0 {
		q.limit = 100
	}
	fs.StringVar(&q.domain, "domain", "", "exact hostname")
	fs.StringVar(&q.network, "network", "", "public, none, or private:<name>")
	fs.StringVar(&q.route, "route", "", "exact route")
	fs.StringVar(&q.cache, "cache", "", "hit, miss, or joined")
	fs.BoolVar(&q.failures, "failures", false, "only failed requests")
}
func (q statsQueryFlags) selector() (stats.Selector, error) {
	s := stats.Selector{Domain: q.domain, Network: q.network, Route: q.route, Cache: q.cache, Failures: q.failures}
	if q.limit <= 0 {
		return s, errors.New("limit must be positive")
	}
	_, _, err := s.Where()
	return s, err
}

type historyWriter struct {
	io.Writer
	err error
}

func (w *historyWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.Writer.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}
func runHistory(ctx context.Context, dir string, asJSON bool, q statsQueryFlags, out, errout io.Writer) (code int) {
	checked := &historyWriter{Writer: out}
	out = checked
	defer func() {
		if checked.err != nil {
			fmt.Fprintln(errout, "analytics history output:", checked.err)
			code = 1
		}
	}()
	s, err := q.selector()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 2
	}
	h, err := stats.ReadHistory(ctx, dir, time.Now(), q.since, q.limit, s)
	if err != nil {
		fmt.Fprintln(errout, "analytics history:", err)
		return 1
	}
	if asJSON {
		if err = json.NewEncoder(out).Encode(h); err != nil {
			fmt.Fprintln(errout, "analytics history:", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(out, "requested since %s; available since %s; until %s; precision %s; truncated %t\n", h.RequestedSince.Format(time.RFC3339Nano), h.AvailableSince.Format(time.RFC3339Nano), h.Until.Format(time.RFC3339Nano), h.Precision, h.Truncated)
	fmt.Fprintf(out, "health %s; unknown gap %t\n", strconv.QuoteToASCII(h.Health.State), h.Health.UnknownGap)
	if h.Health.DroppedClients != nil {
		fmt.Fprintf(out, "known dropped clients %d, exchanges %d, malformed %d\n", *h.Health.DroppedClients, *h.Health.DroppedAttempts, *h.Health.Malformed)
	}
	if h.Health.LossStart != nil && h.Health.LossEnd != nil {
		fmt.Fprintf(out, "known loss %s to %s\n", h.Health.LossStart.Format(time.RFC3339Nano), h.Health.LossEnd.Format(time.RFC3339Nano))
	}
	if h.Health.UnknownSince != nil && h.Health.UnknownThrough != nil {
		fmt.Fprintf(out, "unknown gap %s to %s\n", h.Health.UnknownSince.Format(time.RFC3339Nano), h.Health.UnknownThrough.Format(time.RFC3339Nano))
	}
	for _, c := range h.Coverage {
		fmt.Fprintf(out, "coverage %s to %s clean=%t\n", c.Start.Format(time.RFC3339Nano), c.End.Format(time.RFC3339Nano), c.Clean)
	}
	for _, e := range h.Events {
		printStatsEvent(out, e)
	}
	return 0
}
func printStatsEvent(out io.Writer, e stats.Event) error {
	network := "none"
	if e.Public {
		network = "public"
	} else if e.Network != "" {
		network = "private:" + e.Network
	}
	_, err := fmt.Fprintf(out, "%s %s type=%d transport=%s route=%s network=%s cache=%s result=%s rcode=%d elapsed_ns=%d delivery_failed=%t\n", e.Timestamp.Format(time.RFC3339Nano), strconv.QuoteToASCII(e.Name), e.Type, strconv.QuoteToASCII(e.Transport), strconv.QuoteToASCII(e.Route), strconv.QuoteToASCII(network), strconv.QuoteToASCII(e.Cache), strconv.QuoteToASCII(e.Result), e.Rcode, e.ElapsedNS, e.DeliveryFailed)
	return err
}
