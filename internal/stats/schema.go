package stats

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/bits"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	namely "github.com/d1ys3nk0/namely-core"
	"golang.org/x/net/publicsuffix"
	_ "modernc.org/sqlite"
)

const schemaVersion = 1

const schema = `
CREATE TABLE settings (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	generation INTEGER NOT NULL,
	generation_start_ns INTEGER NOT NULL,
	event_ns INTEGER NOT NULL,
	hour_ns INTEGER NOT NULL,
	day_ns INTEGER NOT NULL,
	disk_bytes INTEGER NOT NULL,
	clients INTEGER NOT NULL DEFAULT 0,
	exchanges INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts_ns INTEGER NOT NULL,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	domain TEXT NOT NULL,
	qtype INTEGER NOT NULL,
	transport TEXT NOT NULL,
	route TEXT NOT NULL,
	network TEXT NOT NULL,
	public INTEGER NOT NULL,
	cache TEXT NOT NULL,
	result TEXT NOT NULL,
	rcode INTEGER NOT NULL,
	elapsed_ns INTEGER NOT NULL,
	delivery_failed INTEGER NOT NULL
);
CREATE INDEX events_time ON events(ts_ns, id);
CREATE TABLE rollups (
	id INTEGER PRIMARY KEY,
	tier TEXT NOT NULL,
	bucket_ns INTEGER NOT NULL,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	domain TEXT NOT NULL,
	qtype INTEGER NOT NULL,
	transport TEXT NOT NULL,
	route TEXT NOT NULL,
	network TEXT NOT NULL,
	public INTEGER NOT NULL,
	cache TEXT NOT NULL,
	result TEXT NOT NULL,
	rcode INTEGER NOT NULL,
	delivery_failed INTEGER NOT NULL,
	count INTEGER NOT NULL,
	first_ns INTEGER NOT NULL,
	last_ns INTEGER NOT NULL,
	UNIQUE (tier,bucket_ns,kind,name,qtype,transport,route,network,public,cache,result,rcode,delivery_failed)
);
CREATE TABLE latency (
	rollup_id INTEGER NOT NULL REFERENCES rollups(id) ON DELETE CASCADE,
	bin_ns INTEGER NOT NULL,
	count INTEGER NOT NULL,
	PRIMARY KEY (rollup_id, bin_ns)
) WITHOUT ROWID;
CREATE TABLE coverage (
	id INTEGER PRIMARY KEY,
	start_ns INTEGER NOT NULL,
	end_ns INTEGER NOT NULL,
	clean INTEGER NOT NULL
);
PRAGMA user_version=1;
`

const (
	pageSize    = 4096
	ioDeadline  = 750 * time.Millisecond
	busyTimeout = "200"
)

func openDB(dir string, write bool, diskBytes int64) (*sql.DB, error) {
	if err := checkFiles(dir); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(dir, databaseFile))}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout("+busyTimeout+")")
	q.Add("_pragma", "trusted_schema(OFF)")
	if write {
		q.Set("mode", "rw")
		q.Set("_txlock", "immediate")
		q.Add("_pragma", "foreign_keys(ON)")
		q.Add("_pragma", "temp_store(MEMORY)")
		q.Add("_pragma", "synchronous(FULL)")
		if diskBytes > 0 {
			// Reserve over half the budget for rollback page images and
			// their headers. Keep the smaller side files outside this cap.
			pages := diskBytes / (2 * (pageSize + 512))
			q.Add("_pragma", fmt.Sprintf("max_page_count(%d)", pages))
		}
	}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

type settings struct {
	generation uint64
	start      int64
	retention  Retention
	budget     int64
	clients    uint64
	exchanges  uint64
}

func readSettings(ctx context.Context, tx *sql.Tx) (settings, error) {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return settings{}, err
	}
	if v != schemaVersion {
		return settings{}, fmt.Errorf("unsupported analytics schema version %d", v)
	}
	var s settings
	err := tx.QueryRowContext(ctx, `SELECT generation,generation_start_ns,event_ns,hour_ns,day_ns,disk_bytes,clients,exchanges
FROM settings WHERE id=1`).Scan(&s.generation, &s.start, &s.retention.Events, &s.retention.Hourly, &s.retention.Daily, &s.budget, &s.clients, &s.exchanges)
	if err != nil {
		return settings{}, err
	}
	if s.generation == 0 || !s.retention.valid() || s.budget < minDiskBytes {
		return settings{}, errors.New("invalid analytics settings")
	}
	return s, nil
}

func insertEvent(ctx context.Context, tx *sql.Tx, e namely.Observation, now time.Time, retention Retention) error {
	ts := e.Timestamp.UnixNano()
	domain := registeredDomain(e.Name)
	if ts >= now.Add(-retention.Events).UnixNano() {
		_, err := tx.ExecContext(ctx, `INSERT INTO events
(ts_ns,kind,name,domain,qtype,transport,route,network,public,cache,result,rcode,elapsed_ns,delivery_failed)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, ts, e.Kind, e.Name, domain, e.Type, e.Transport, e.Route, e.Network,
			e.Public, e.Cache, e.Result, e.Rcode, e.Elapsed.Nanoseconds(), e.DeliveryFailed)
		if err != nil {
			return err
		}
	}
	for _, tier := range []struct {
		name      string
		width     time.Duration
		retention time.Duration
	}{
		{"hour", time.Hour, retention.Hourly},
		{"day", 24 * time.Hour, retention.Daily},
	} {
		bucket := e.Timestamp.UTC().Truncate(tier.width)
		if bucket.Before(now.Add(-tier.retention)) {
			continue
		}
		var id int64
		err := tx.QueryRowContext(ctx, `INSERT INTO rollups
(tier,bucket_ns,kind,name,domain,qtype,transport,route,network,public,cache,result,rcode,delivery_failed,count,first_ns,last_ns)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)
ON CONFLICT DO UPDATE SET count=count+1,first_ns=min(first_ns,excluded.first_ns),last_ns=max(last_ns,excluded.last_ns)
RETURNING id`, tier.name, bucket.UnixNano(), e.Kind, e.Name, domain, e.Type, e.Transport, e.Route, e.Network,
			e.Public, e.Cache, e.Result, e.Rcode, e.DeliveryFailed, ts, ts).Scan(&id)
		if err != nil {
			return err
		}
		if e.Kind == namely.ObservationClient {
			if _, err := tx.ExecContext(ctx, `INSERT INTO latency(rollup_id,bin_ns,count) VALUES (?,?,1)
ON CONFLICT DO UPDATE SET count=count+1`, id, latencyBin(e.Elapsed.Nanoseconds())); err != nil {
				return err
			}
		}
	}
	return nil
}

func registeredDomain(name string) string {
	suffix, icann := publicsuffix.PublicSuffix(name)
	// The bundled list marks both private suffixes and the implicit
	// unmanaged TLD fallback false. Private suffixes have multiple labels.
	if !icann && !strings.Contains(suffix, ".") {
		return name
	}
	if domain, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return domain
	}
	return name
}

// latencyBin returns the lower bound of a sparse logarithmic bin with eight
// subdivisions per power of two. Durations less than 16 ns retain exact bins.
func latencyBin(ns int64) int64 {
	shift := max(0, bits.Len64(uint64(ns))-4)
	return ns >> shift << shift
}

func prune(ctx context.Context, tx *sql.Tx, now time.Time, r Retention) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM events WHERE ts_ns < ?", now.Add(-r.Events).UnixNano()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM rollups WHERE (tier='hour' AND bucket_ns < ?) OR (tier='day' AND bucket_ns < ?)`,
		now.Add(-r.Hourly).UnixNano(), now.Add(-r.Daily).UnixNano()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM coverage WHERE end_ns < ?", now.Add(-r.Daily).UnixNano())
	return err
}
