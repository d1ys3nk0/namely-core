package stats

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	namely "github.com/d1ys3nk0/namely-core"
)

const (
	defaultDiskBytes = 256 << 20
	minDiskBytes     = 1 << 20
	queueCapacity    = 2048
	batchCapacity    = 256
	batchInterval    = 250 * time.Millisecond
	pruneInterval    = time.Minute
)

type Retention struct {
	Events time.Duration `json:"events_ns"`
	Hourly time.Duration `json:"hourly_ns"`
	Daily  time.Duration `json:"daily_ns"`
}

func DefaultRetention() Retention {
	return Retention{24 * time.Hour, 30 * 24 * time.Hour, 365 * 24 * time.Hour}
}

func (r Retention) valid() bool {
	return r.Events > 0 && r.Events < r.Hourly && r.Hourly < r.Daily
}

type Options struct {
	Retention Retention
	DiskBytes int64
	Clock     func() time.Time
}

// Validate accepts zero-valued options as defaults.
func (o Options) Validate() error {
	if o.Retention != (Retention{}) && !o.Retention.valid() {
		return errors.New("retention requires positive, increasing event, hourly and daily durations")
	}
	if o.DiskBytes != 0 && o.DiskBytes < minDiskBytes || o.DiskBytes > 0 && o.DiskBytes/(2*(pageSize+512)) > 4294967294 {
		return errors.New("analytics SQLite budget is outside the supported range")
	}
	return nil
}

// Writer is a single asynchronous consumer. Close after the listeners stop.
type Writer struct {
	dir      string
	db       *sql.DB
	lock     *os.File
	opts     Options
	observer *namely.Observer
	stop     chan struct{}
	done     chan struct{}
	closeErr error
	health   Health
	coverage int64
	pruned   time.Time
}

func Start(ctx context.Context, path string, opts Options) (*Writer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if opts.Retention == (Retention{}) {
		opts.Retention = DefaultRetention()
	}
	if opts.DiskBytes == 0 {
		opts.DiskBytes = defaultDiskBytes
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	dir, err := privateDir(path, true)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lock, acquired, err := tryLock(dir, writerFile, true)
	if err != nil {
		return nil, err
	}
	if !acquired {
		return nil, errors.New("analytics directory already has an active writer")
	}
	w := &Writer{dir: dir, lock: lock, opts: opts, stop: make(chan struct{}), done: make(chan struct{})}
	err = ctx.Err()
	if err == nil {
		err = w.initialize(ctx)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		if w.db != nil {
			_ = w.db.Close()
		}
		_ = lock.Close()
		return nil, err
	}
	go w.run()
	return w, nil
}

func (w *Writer) initialize(parent context.Context) error {
	if err := checkFiles(w.dir); err != nil {
		return err
	}
	f, err := privateFile(filepath.Join(w.dir, databaseFile), os.O_RDWR|os.O_CREATE)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	_ = f.Close()
	if err != nil {
		return err
	}
	w.db, err = openDB(w.dir, true, w.opts.DiskBytes)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, ioDeadline)
	defer cancel()
	var journal string
	var size int64
	if err := w.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		return err
	}
	if err := w.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size); err != nil {
		return err
	}
	if journal != "delete" || size != pageSize {
		return errors.New("unsupported analytics SQLite journal mode or page size")
	}
	if info.Size() > w.opts.DiskBytes/(2*(pageSize+512))*pageSize {
		return errors.New("existing analytics database exceeds the configured SQLite budget")
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := w.opts.Clock().UTC()
	if info.Size() == 0 {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO settings (id,generation,generation_start_ns,event_ns,hour_ns,day_ns,disk_bytes)
VALUES (1,1,?,?,?,?,?)`, now.UnixNano(), w.opts.Retention.Events, w.opts.Retention.Hourly, w.opts.Retention.Daily, w.opts.DiskBytes)
		if err != nil {
			return err
		}
	}
	s, err := readSettings(ctx, tx)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE settings SET event_ns=?,hour_ns=?,day_ns=?,disk_bytes=? WHERE id=1",
		w.opts.Retention.Events, w.opts.Retention.Hourly, w.opts.Retention.Daily, w.opts.DiskBytes); err != nil {
		return err
	}
	// A longer retention setting applies to new data. Expired rows from
	// the previous setting may still exist after the store was offline.
	retention := Retention{
		Events: min(s.retention.Events, w.opts.Retention.Events),
		Hourly: min(s.retention.Hourly, w.opts.Retention.Hourly),
		Daily:  min(s.retention.Daily, w.opts.Retention.Daily),
	}
	if err := prune(ctx, tx, now, retention); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := parent.Err(); err != nil {
		return err
	}
	w.pruned = now
	w.observer = namely.NewObserver(queueCapacity, s.generation)
	previous, _ := readHealth(w.dir)
	if err := parent.Err(); err != nil {
		return err
	}
	w.adopt(s.generation, now)
	if info.Size() != 0 && previous.Generation == s.generation {
		w.health.Malformed = previous.Malformed
		w.health.DroppedClients = previous.DroppedClients
		w.health.DroppedAttempts = previous.DroppedAttempts
		w.health.LossStart = previous.LossStart
		w.health.LossEnd = previous.LossEnd
		w.health.UnknownGap = previous.UnknownGap
		w.health.UnknownSince = previous.UnknownSince
		w.health.UnknownThrough = previous.UnknownThrough
		if previous.State != "stopped" {
			w.health.noteUnknown(previous.Updated, now)
		}
	} else if info.Size() != 0 {
		start := time.Unix(0, s.start).UTC()
		w.health.noteUnknown(&start, now)
	}
	w.health.State, w.health.Updated = "active", &now
	// A store without a writable health record may still start recording.
	_ = writeHealth(w.dir, w.health)
	return nil
}

func (w *Writer) Observer() *namely.Observer { return w.observer }

// Close requests a bounded final flush and waits for database and lock closure.
// Call it once, after shutting down the policy listeners.
func (w *Writer) Close() error {
	return w.CloseContext(context.Background())
}

// CloseContext requests the final flush and bounds the caller's wait.
// The writer retains ownership until cleanup finishes. Call it once.
func (w *Writer) CloseContext(ctx context.Context) error {
	close(w.stop)
	select {
	case <-w.done:
		return w.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Writer) run() {
	defer close(w.done)
	defer w.lock.Close()
	defer w.db.Close()
	ticker := time.NewTicker(batchInterval)
	defer ticker.Stop()
	batch := make([]namely.Observation, 0, batchCapacity)
	for {
		select {
		case <-ticker.C:
			batch = w.collect(batch[:0], batchCapacity)
			_ = w.flush(batch, false)
		case <-w.stop:
			batch = w.collect(batch[:0], queueCapacity)
			w.closeErr = w.flush(batch, true)
			return
		}
	}
}

func (w *Writer) collect(batch []namely.Observation, limit int) []namely.Observation {
	for len(batch) < limit {
		select {
		case e := <-w.observer.Events():
			batch = append(batch, e)
		default:
			return batch
		}
	}
	return batch
}

func (w *Writer) adopt(generation uint64, now time.Time) {
	w.observer.AdvanceGeneration(generation)
	w.coverage = 0
	w.health = Health{Generation: generation, Started: &now}
}

func (w *Writer) flush(batch []namely.Observation, closing bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), ioDeadline)
	defer cancel()
	now := w.opts.Clock().UTC()
	err := w.persist(ctx, batch, now, closing)
	if err != nil {
		w.health.State = "degraded"
		w.health.Problem = "SQLite write failed. Verify free space, write access and the configured budget"
		for _, e := range batch {
			if e.Generation != w.health.Generation {
				continue
			}
			if e.Kind == namely.ObservationClient {
				w.health.DroppedClients++
			} else {
				w.health.DroppedAttempts++
			}
			w.noteLoss(e.Timestamp, now)
		}
	} else if closing {
		w.health.State = "stopped"
		w.health.Problem = ""
	} else {
		w.health.State = "active"
		w.health.Problem = ""
	}
	w.health.Updated = &now
	record := w.health
	counters := w.observer.Counters()
	record.Malformed += counters.Malformed
	record.DroppedClients += counters.DroppedClients
	record.DroppedAttempts += counters.DroppedAttempts
	if counters.DroppedClients+counters.DroppedAttempts > 0 {
		// The receipt queue has counters. Scope these drops to at most
		// this generation's current writer session.
		if record.LossStart == nil || record.Started.Before(*record.LossStart) {
			record.LossStart = record.Started
		}
		record.LossEnd = &now
	}
	return errors.Join(err, writeHealth(w.dir, record))
}

func (w *Writer) noteLoss(first, last time.Time) {
	if w.health.LossStart == nil || first.Before(*w.health.LossStart) {
		w.health.LossStart = &first
	}
	w.health.LossEnd = &last
}

func (w *Writer) persist(ctx context.Context, batch []namely.Observation, now time.Time, closing bool) error {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s, err := readSettings(ctx, tx)
	if err != nil {
		return err
	}
	if s.generation != w.health.Generation {
		// This is an independently committed clear. Publish the new receipt
		// generation before writing its health acknowledgement. Records
		// already queued or still in flight retain their old tags.
		w.adopt(s.generation, now)
	}
	coverage := w.coverage
	if coverage == 0 {
		start := w.health.Started.UnixNano()
		err := tx.QueryRowContext(ctx, `INSERT INTO coverage(start_ns,end_ns,clean) VALUES (?,?,?) RETURNING id`,
			start, max(start, now.UnixNano()), closing).Scan(&coverage)
		if err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, "UPDATE coverage SET end_ns=max(end_ns,?),clean=? WHERE id=?", now.UnixNano(), closing, coverage); err != nil {
		return err
	}
	pruning := now.Sub(w.pruned) >= pruneInterval
	if pruning {
		if err := prune(ctx, tx, now, s.retention); err != nil {
			return err
		}
	}
	var clients, attempts uint64
	for _, e := range batch {
		if e.Generation != s.generation {
			continue
		}
		if err := insertEvent(ctx, tx, e, now, s.retention); err != nil {
			return err
		}
		if e.Kind == namely.ObservationClient {
			clients++
		} else {
			attempts++
		}
	}
	if clients+attempts > 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE settings SET clients=clients+?,exchanges=exchanges+? WHERE id=1", clients, attempts); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit analytics batch: %w", err)
	}
	w.coverage = coverage
	if pruning {
		w.pruned = now
	}
	return nil
}
