package stats

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"
)

// Health is independently published by the writer. Explicit losses are lower
// bounds for this clear generation. A missing or stale heartbeat leaves the
// unflushed interval unknown. LossStart and LossEnd bound known losses.
type Health struct {
	Generation      uint64     `json:"generation"`
	State           string     `json:"state"`
	Problem         string     `json:"problem,omitempty"`
	Started         *time.Time `json:"writer_started_utc"`
	Updated         *time.Time `json:"health_updated_utc"`
	Malformed       uint64     `json:"malformed"`
	DroppedClients  uint64     `json:"dropped_clients"`
	DroppedAttempts uint64     `json:"dropped_attempts"`
	LossStart       *time.Time `json:"loss_start_utc"`
	LossEnd         *time.Time `json:"loss_end_utc"`
	UnknownGap      bool       `json:"unknown_gap"`
	UnknownSince    *time.Time `json:"unknown_since_utc"`
	UnknownThrough  *time.Time `json:"unknown_through_utc"`
}

func (h *Health) noteUnknown(since *time.Time, through time.Time) {
	h.UnknownGap = true
	if since != nil && (h.UnknownSince == nil || since.Before(*h.UnknownSince)) {
		h.UnknownSince = since
	}
	if h.UnknownThrough == nil || through.After(*h.UnknownThrough) {
		h.UnknownThrough = &through
	}
}

func readHealth(dir string) (Health, error) {
	f, err := privateFile(filepath.Join(dir, healthFile), os.O_RDONLY)
	if err != nil {
		return Health{}, err
	}
	defer f.Close()
	var health Health
	err = json.NewDecoder(io.LimitReader(f, 4096)).Decode(&health)
	return health, err
}

func writeHealth(dir string, health Health) error {
	pending := filepath.Join(dir, pendingFile)
	f, err := privateFile(pending, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		return err
	}
	err = f.Truncate(0)
	if err == nil {
		err = json.NewEncoder(f).Encode(health)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(pending, filepath.Join(dir, healthFile))
}

// Snapshot supplies a short read transaction and the authoritative retention
// cutoffs. Queries must apply the applicable cutoff even if a writer has not
// yet pruned the corresponding rows.
type Snapshot struct {
	Tx              *sql.Tx
	Generation      uint64
	GenerationStart time.Time
	Now             time.Time
	EventCutoff     time.Time
	HourCutoff      time.Time
	DayCutoff       time.Time
	settings        settings
}

// ReadSnapshot uses a read-only SQLite connection and never creates a store.
// The callback must finish reading before it returns.
func ReadSnapshot(parent context.Context, path string, now time.Time, read func(context.Context, Snapshot) error) error {
	dir, err := privateDir(path, false)
	if err != nil {
		return err
	}
	db, err := openDB(dir, false, 0)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(parent, ioDeadline)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s, err := readSettings(ctx, tx)
	if err != nil {
		return err
	}
	now = now.UTC()
	return read(ctx, Snapshot{
		Tx: tx, Generation: s.generation, GenerationStart: time.Unix(0, s.start).UTC(), Now: now,
		EventCutoff: now.Add(-s.retention.Events), HourCutoff: now.Add(-s.retention.Hourly),
		DayCutoff: now.Add(-s.retention.Daily), settings: s,
	})
}

type Status struct {
	SchemaVersion int `json:"schema_version"`
	Health
	Active               bool       `json:"writer_lock_held"`
	Retention            *Retention `json:"retention"`
	DiskBytes            *int64     `json:"sqlite_budget_bytes"`
	GenerationStart      *time.Time `json:"generation_started_utc"`
	CoverageStart        *time.Time `json:"coverage_start_utc"`
	CoverageEnd          *time.Time `json:"coverage_end_utc"`
	Clients              *uint64    `json:"committed_clients"`
	Exchanges            *uint64    `json:"committed_exchanges"`
	RetainedClients      *uint64    `json:"retained_client_events"`
	KnownMalformed       *uint64    `json:"malformed"`
	KnownDroppedClients  *uint64    `json:"dropped_clients"`
	KnownDroppedAttempts *uint64    `json:"dropped_attempts"`
}

// ReadStatus may report partial health alongside a database access error.
func ReadStatus(ctx context.Context, path string, now time.Time) (Status, error) {
	dir, err := privateDir(path, false)
	if err != nil {
		return Status{}, err
	}
	if err := checkFiles(dir); err != nil {
		return Status{}, err
	}
	lock, offline, err := tryLock(dir, writerFile, false)
	if err != nil {
		return Status{}, err
	}
	if lock != nil {
		_ = lock.Close()
	}
	status := Status{SchemaVersion: 1, Active: !offline}
	health, healthErr := readHealth(dir)
	err = ReadSnapshot(ctx, dir, now, func(ctx context.Context, snap Snapshot) error {
		s := snap.settings
		status.Retention, status.DiskBytes = &s.retention, &s.budget
		status.GenerationStart, status.Clients, status.Exchanges = &snap.GenerationStart, &s.clients, &s.exchanges
		status.Generation = s.generation
		var count uint64
		err := snap.Tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE ts_ns>=? AND kind='client'`, snap.EventCutoff.UnixNano()).Scan(&count)
		if err != nil {
			return err
		}
		status.RetainedClients = &count
		var first, last sql.NullInt64
		var unknown bool
		err = snap.Tx.QueryRowContext(ctx, `SELECT min(start_ns),max(end_ns),coalesce(sum(clean=0) > ?, 0)
FROM coverage WHERE end_ns>=?`, !offline, snap.DayCutoff.UnixNano()).Scan(&first, &last, &unknown)
		if err != nil {
			return err
		}
		if first.Valid {
			start := time.Unix(0, max(first.Int64, snap.DayCutoff.UnixNano())).UTC()
			end := time.Unix(0, last.Int64).UTC()
			status.CoverageStart, status.CoverageEnd = &start, &end
		}
		status.UnknownGap = unknown
		return nil
	})
	if healthErr == nil && (status.Generation == 0 || status.Generation == health.Generation) {
		health.UnknownGap = health.UnknownGap || status.UnknownGap
		status.Health = health
		status.KnownMalformed, status.KnownDroppedClients, status.KnownDroppedAttempts =
			&status.Malformed, &status.DroppedClients, &status.DroppedAttempts
	} else {
		status.State = "unknown"
		status.noteUnknown(status.GenerationStart, now.UTC())
	}
	if (status.State == "active" || status.State == "degraded") && offline || !offline && (status.Updated == nil || now.Sub(*status.Updated) > 3*time.Second) {
		status.State = "stale"
		status.noteUnknown(status.Updated, now.UTC())
	}
	if err != nil {
		status.noteUnknown(status.Updated, now.UTC())
		if status.State == "active" {
			status.State = "degraded"
		}
		status.Problem = "analytics database unavailable. Verify read access and retry"
	}
	return status, err
}

// Clear atomically removes a generation. Successful online clear waits for
// the active writer to switch new receipts to the committed generation.
func Clear(parent context.Context, path string) error {
	dir, err := privateDir(path, false)
	if err != nil {
		return err
	}
	if err := checkFiles(dir); err != nil {
		return err
	}
	control, held, err := tryLock(dir, clearFile, true)
	if err != nil {
		return err
	}
	if !held {
		return errors.New("another analytics clear is in progress")
	}
	defer control.Close()
	writer, offline, err := tryLock(dir, writerFile, true)
	if err != nil {
		return err
	}
	if writer != nil {
		defer writer.Close()
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	gen, err := clearDB(ctx, dir, now)
	if err != nil {
		return err
	}
	if !offline {
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			health, err := readHealth(dir)
			if err == nil && health.Generation == gen {
				return nil
			}
			// A stopped or crashed writer cannot produce stale data.
			lock, stopped, err := tryLock(dir, writerFile, true)
			if err != nil {
				return fmt.Errorf("history removed but writer acknowledgement is unavailable: %w", err)
			}
			if stopped {
				defer lock.Close()
				// Recheck under the writer lock so a just-stopped writer's
				// counters for post-clear receipts remain intact.
				health, err := readHealth(dir)
				if err == nil && health.Generation == gen {
					return nil
				}
				break
			}
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return fmt.Errorf("history removed but writer acknowledgement timed out: %w", ctx.Err())
			}
		}
	}
	stopped := time.Now().UTC()
	health := Health{Generation: gen, State: "stopped", Updated: &stopped}
	if !offline {
		// The former writer may have accepted new-generation receipts
		// before exiting without acknowledging that generation.
		health.noteUnknown(&now, stopped)
	}
	if err := writeHealth(dir, health); err != nil {
		return fmt.Errorf("history removed but could not reset the health record: %w", err)
	}
	return nil
}

func clearDB(parent context.Context, dir string, now time.Time) (uint64, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	db, err := openDB(dir, true, 0)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	s, err := readSettings(ctx, tx)
	if err != nil {
		return 0, err
	}
	if s.generation >= math.MaxInt64 {
		return 0, errors.New("analytics generation counter exhausted")
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM events; DELETE FROM rollups; DELETE FROM coverage;`)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE settings SET generation=generation+1, generation_start_ns=?, clients=0, exchanges=0 WHERE id=1`, now.UnixNano())
	if err != nil {
		return 0, err
	}
	return s.generation + 1, tx.Commit()
}
