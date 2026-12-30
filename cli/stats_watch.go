package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/d1ys3nk0/namely-core/internal/stats"
)

func runWatch(ctx context.Context, dir string, asJSON bool, q statsQueryFlags, out, errout io.Writer) int {
	q.limit = 1 // watch has no historical limit
	selector, err := q.selector()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 2
	}
	status, err := stats.ReadStatus(ctx, dir, time.Now())
	if err != nil {
		fmt.Fprintln(errout, "analytics watch:", err)
		return 1
	}
	cursor, err := stats.StartWatch(ctx, dir, selector)
	if err != nil {
		fmt.Fprintln(errout, "analytics watch:", err)
		return 1
	}

	if status.DroppedClients > 0 || status.DroppedAttempts > 0 {
		fmt.Fprintln(errout, "analytics watch: collection reported dropped records")
	}
	if status.UnknownGap {
		fmt.Fprintln(errout, "analytics watch: collection has an unmeasured gap")
	}
	if status.State == "degraded" {
		fmt.Fprintln(errout, "analytics watch: writer degraded; collection may have gaps")
	}
	if !status.Active {
		fmt.Fprintln(errout, "analytics watch: writer stopped; waiting for restart")
	}
	if status.State == "stale" || status.State == "unknown" {
		fmt.Fprintln(errout, "analytics watch: writer health unavailable; collection may have gaps")
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	checked := &historyWriter{Writer: out}
	encoder := json.NewEncoder(checked)
	for {
		batch, err := cursor.Poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			fmt.Fprintln(errout, "analytics watch:", err)
			return 1
		}
		if batch.Reset {
			fmt.Fprintln(errout, "analytics watch: history cleared; events may have been lost")
		}
		if batch.Gap {
			fmt.Fprintln(errout, "analytics watch: committed events expired or were pruned before delivery")
		}
		for _, e := range batch.Events {
			if ctx.Err() != nil {
				return 0
			}
			if asJSON {
				err = encoder.Encode(struct {
					SchemaVersion int         `json:"schema_version"`
					Kind          string      `json:"kind"`
					Event         stats.Event `json:"event"`
				}{1, "event", e})
			} else {
				err = printStatsEvent(checked, e)
			}
			if err == nil {
				err = checked.err
			}
			if err != nil {
				fmt.Fprintln(errout, "analytics watch:", err)
				return 1
			}
		}

		next, err := stats.ReadStatus(ctx, dir, time.Now())
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			fmt.Fprintln(errout, "analytics watch:", err)
			return 1
		}
		if next.Generation == status.Generation {
			if next.DroppedClients > status.DroppedClients || next.DroppedAttempts > status.DroppedAttempts {
				fmt.Fprintln(errout, "analytics watch: collection reported dropped records")
			}
			if next.UnknownGap && !status.UnknownGap {
				fmt.Fprintln(errout, "analytics watch: collection has an unmeasured gap")
			}
		}
		if status.Active && !next.Active {
			fmt.Fprintln(errout, "analytics watch: writer stopped; waiting for restart")
		}
		if next.Active && (!status.Active || status.Started != nil && next.Started != nil && !status.Started.Equal(*next.Started)) {
			fmt.Fprintln(errout, "analytics watch: writer restarted; collection may have gaps")
		}
		if next.State == "degraded" && status.State != "degraded" {
			fmt.Fprintln(errout, "analytics watch: writer degraded; collection may have gaps")
		}
		if next.State == "unknown" && status.State != "unknown" {
			fmt.Fprintln(errout, "analytics watch: writer health unavailable; collection may have gaps")
		}
		if next.State == "stale" && status.State != "stale" {
			fmt.Fprintln(errout, "analytics watch: writer heartbeat is stale; collection may have gaps")
		}
		status = next
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
		}
	}
}
