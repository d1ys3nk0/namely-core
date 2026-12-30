package stats_test

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/internal/stats"
)

func TestWatchSubscribesAfterTransientDatabaseLock(t *testing.T) {
	dir := privatePath(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	w, err := stats.Start(ctx, dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}

	u := url.URL{Scheme: "file", Path: filepath.Join(dir, "history.sqlite"), RawQuery: "mode=rw&_txlock=exclusive"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	unlocked := make(chan error, 1)
	timer := time.AfterFunc(500*time.Millisecond, func() { unlocked <- tx.Rollback() })
	defer func() {
		if timer.Stop() {
			_ = tx.Rollback()
		}
	}()

	cursor, err := stats.StartWatch(ctx, dir, stats.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-unlocked; err != nil {
		t.Fatal(err)
	}
	batch, err := cursor.Poll(ctx)
	if err != nil || len(batch.Events) != 0 || batch.Gap {
		t.Fatalf("new watch: %+v %v", batch, err)
	}
}

func TestWatchStartsAfterExistingEvents(t *testing.T) {
	dir := privatePath(t)
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	query(t, s.Addr(), "old.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 })
	cursor, err := stats.StartWatch(context.Background(), dir, stats.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := cursor.Poll(context.Background())
	if err != nil || len(batch.Events) != 0 {
		t.Fatalf("old event replayed: %+v %v", batch, err)
	}
	query(t, s.Addr(), "new.example.test.")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		batch, err = cursor.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(batch.Events) > 0 {
			if batch.Events[0].Name != "new.example.test" {
				t.Fatalf("wrong event: %+v", batch)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("new event not delivered within one second")
}

func TestWatchReportsClearAndContinues(t *testing.T) {
	dir := privatePath(t)
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	cursor, err := stats.StartWatch(context.Background(), dir, stats.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "before-clear.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 })
	if err := stats.Clear(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "after-clear.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 })
	batch, err := cursor.Poll(context.Background())
	if err != nil || !batch.Reset || len(batch.Events) != 1 || batch.Events[0].Name != "after-clear.example.test" {
		t.Fatalf("clear: %+v %v", batch, err)
	}
	batch, err = cursor.Poll(context.Background())
	if err != nil || batch.Reset || len(batch.Events) != 0 {
		t.Fatalf("replay: %+v %v", batch, err)
	}
}

func TestWatchFiltersWithoutFalseGaps(t *testing.T) {
	dir := privatePath(t)
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	cursor, err := stats.StartWatch(context.Background(), dir, stats.Selector{Domain: "match.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "ignored.example.test.")
	query(t, s.Addr(), "match.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 2 })
	batch, err := cursor.Poll(context.Background())
	if err != nil || batch.Gap || len(batch.Events) != 1 || batch.Events[0].Name != "match.example.test" {
		t.Fatalf("filtered: %+v %v", batch, err)
	}
}

func TestWatchReportsExpiredUnreadEvents(t *testing.T) {
	dir := privatePath(t)
	w, err := stats.Start(context.Background(), dir, stats.Options{Retention: stats.Retention{Events: time.Second, Hourly: time.Hour, Daily: 24 * time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	cursor, err := stats.StartWatch(context.Background(), dir, stats.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "expired.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 })
	time.Sleep(time.Second)
	batch, err := cursor.Poll(context.Background())
	if err != nil || !batch.Gap || len(batch.Events) != 0 {
		t.Fatalf("expired: %+v %v", batch, err)
	}
}

func TestWatchContinuesAfterWriterRestart(t *testing.T) {
	dir := privatePath(t)
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := stats.StartWatch(context.Background(), dir, stats.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	query(t, s.Addr(), "restart.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 1 })
	batch, err := cursor.Poll(context.Background())
	if err != nil || batch.Gap || batch.Reset || len(batch.Events) != 1 || batch.Events[0].Name != "restart.example.test" {
		t.Fatalf("restart: %+v %v", batch, err)
	}
}

func TestWatchDeliversInRecordingOrderOnce(t *testing.T) {
	dir := privatePath(t)
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := listen(t, w, namely.ResolveOptions{})
	defer s.Close()
	cursor, err := stats.StartWatch(context.Background(), dir, stats.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	query(t, s.Addr(), "first.example.test.")
	query(t, s.Addr(), "second.example.test.")
	awaitStatus(t, dir, func(s stats.Status) bool { return *s.Clients == 2 })
	batch, err := cursor.Poll(context.Background())
	if err != nil || batch.Gap || len(batch.Events) != 2 || batch.Events[0].Name != "first.example.test" || batch.Events[1].Name != "second.example.test" {
		t.Fatalf("order: %+v %v", batch, err)
	}
	batch, err = cursor.Poll(context.Background())
	if err != nil || len(batch.Events) != 0 {
		t.Fatalf("replay: %+v %v", batch, err)
	}
}
