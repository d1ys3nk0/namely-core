package stats

import (
	"context"
	"errors"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

type WatchBatch struct {
	Events []Event
	// Gap reports that committed rows disappeared before they could be read.
	Gap bool
	// Reset reports a clear since the preceding poll.
	Reset bool
}

type WatchCursor struct {
	path       string
	generation uint64
	id         int64
	where      string
	args       []any
}

// ReadWatchStatus allows brief lock contention while following a live store.
func ReadWatchStatus(ctx context.Context, path string) (Status, error) {
	return retryWatchRead(ctx, func(ctx context.Context) (Status, error) {
		return ReadStatus(ctx, path, time.Now())
	})
}

// retryWatchRead tolerates contention between short snapshots and the writer.
// Permanent errors still end the watch, and retries share one time budget.
func retryWatchRead[T any](parent context.Context, read func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	for {
		value, err := read(ctx)
		if err == nil || ctx.Err() != nil {
			return value, err
		}
		var sqliteErr *sqlite.Error
		if !errors.Is(err, context.DeadlineExceeded) &&
			!(errors.As(err, &sqliteErr) && sqliteErr.Code()&0xff == sqlite3.SQLITE_BUSY) {
			return value, err
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return value, err
		case <-timer.C:
		}
	}
}

// StartWatch establishes the subscription point without replaying old rows.
func StartWatch(ctx context.Context, path string, selector Selector) (*WatchCursor, error) {
	return retryWatchRead(ctx, func(ctx context.Context) (*WatchCursor, error) {
		return startWatch(ctx, path, selector)
	})
}

func startWatch(ctx context.Context, path string, selector Selector) (*WatchCursor, error) {
	where, args, err := selector.Where()
	if err != nil {
		return nil, err
	}
	c := &WatchCursor{path: path, where: where, args: args}
	err = ReadSnapshot(ctx, path, time.Now(), func(ctx context.Context, s Snapshot) error {
		c.generation = s.Generation
		return s.Tx.QueryRowContext(ctx, `SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='events'),0)`).Scan(&c.id)
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Poll reads a bounded batch including exchange rows so that filtering them
// cannot be mistaken for loss. Expired or pruned rows are reported as a gap.
func (c *WatchCursor) Poll(ctx context.Context) (WatchBatch, error) {
	return retryWatchRead(ctx, c.poll)
}

func (c *WatchCursor) poll(ctx context.Context) (WatchBatch, error) {
	var b WatchBatch
	var nextID int64
	var nextGeneration uint64
	err := ReadSnapshot(ctx, c.path, time.Now(), func(ctx context.Context, s Snapshot) error {
		nextID, nextGeneration = c.id, s.Generation
		if s.Generation != c.generation {
			b.Reset = true
		}
		params := append([]any{}, c.args...)
		params = append(params, c.id, s.EventCutoff.UnixNano())
		rows, err := s.Tx.QueryContext(ctx, `SELECT id,ts_ns,name,qtype,transport,route,network,public,cache,result,rcode,elapsed_ns,delivery_failed, (`+c.where+`) FROM events WHERE id>? AND ts_ns>=? ORDER BY id LIMIT 256`, params...)
		if err != nil {
			return err
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var e Event
			var ts int64
			var matches bool
			if err := rows.Scan(&e.ID, &ts, &e.Name, &e.Type, &e.Transport, &e.Route, &e.Network, &e.Public, &e.Cache, &e.Result, &e.Rcode, &e.ElapsedNS, &e.DeliveryFailed, &matches); err != nil {
				return err
			}
			if e.ID > nextID+1 && !b.Reset {
				b.Gap = true
			}
			e.Timestamp = time.Unix(0, ts).UTC()
			nextID = e.ID
			count++
			if matches {
				b.Events = append(b.Events, e)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if count < 256 {
			var high int64
			if err := s.Tx.QueryRowContext(ctx, `SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='events'),0)`).Scan(&high); err != nil {
				return err
			}
			if high > nextID {
				if !b.Reset {
					b.Gap = true
				}
				nextID = high
			}
		}
		return nil
	})
	if err != nil {
		return WatchBatch{}, err
	}
	c.id, c.generation = nextID, nextGeneration
	return b, nil
}
