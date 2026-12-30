package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/cli"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
	"github.com/d1ys3nk0/namely-core/internal/stats"
)

type blockedWatchWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *blockedWatchWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

type shortWatchWriter struct{}

func (shortWatchWriter) Write(p []byte) (int, error) { return 0, nil }

func TestWatchSubprocessStreamsFilteredEvents(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(base, "namely")
	cmd := exec.Command("go", "build", "-o", bin, "../cmd/namely")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, b)
	}
	dir := filepath.Join(base, "stats")
	w, err := stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if w != nil {
			_ = w.Close()
		}
	}()
	profile, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := namely.ListenResolverWithObserver("udp", "127.0.0.1:0", namely.NewResolver(profile, namely.ResolveOptions{}), w.Observer())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if server != nil {
			_ = server.Close()
		}
	}()
	send := func(name string) {
		t.Helper()
		iface := "lo"
		if runtime.GOOS == "darwin" {
			iface = "lo0"
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := adapter.Exchange(ctx, "udp", server.Addr(), iface, dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeTXT))
		if err != nil {
			t.Fatal(err)
		}
	}
	send("old.example.test.")
	deadline := time.Now().Add(3 * time.Second)
	for {
		st, e := stats.ReadStatus(context.Background(), dir, time.Now())
		if e == nil && *st.Clients == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("old event not committed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	child := exec.Command(bin, "stats", "watch", "--stats-dir", dir, "--json", "--domain", "match.example.test")
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	time.Sleep(400 * time.Millisecond)
	send("ignored.example.test.")
	start := time.Now()
	send("match.example.test.")
	lines := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			lines <- sc.Text()
		}
	}()
	select {
	case line := <-lines:
		var event struct {
			SchemaVersion int    `json:"schema_version"`
			Kind          string `json:"kind"`
			Event         struct {
				Name string `json:"name"`
			} `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil || event.SchemaVersion != 1 || event.Kind != "event" || event.Event.Name != "match.example.test" {
			t.Fatalf("unexpected line %q: %v", line, err)
		}
		if time.Since(start) >= time.Second {
			t.Fatalf("delivery took %s", time.Since(start))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not deliver")
	}
	if err = child.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not exit on interrupt")
	}
	// Fill the OS pipe before starting another watcher. Its first event write
	// cannot finish until a reader drains the pipe.
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readEnd.Close()
	defer writeEnd.Close()
	fd := int(writeEnd.Fd())
	if err = syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	fill := make([]byte, 4096)
	filled := 0
	for {
		n, writeErr := syscall.Write(fd, fill)
		if n > 0 {
			filled += n
		}
		err = writeErr
		if err == syscall.EAGAIN {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = syscall.SetNonblock(fd, false); err != nil {
		t.Fatal(err)
	}
	blocked := exec.Command(bin, "stats", "--stats-dir", dir, "watch")
	blocked.Stdout = writeEnd
	blocked.Stderr = os.Stderr
	if err = blocked.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if blocked.ProcessState == nil {
			_ = blocked.Process.Kill()
			_ = blocked.Wait()
		}
	}()
	time.Sleep(400 * time.Millisecond)
	send("blocked.example.test.")
	deadline = time.Now().Add(3 * time.Second)
	for {
		st, e := stats.ReadStatus(context.Background(), dir, time.Now())
		if e == nil && *st.Clients >= 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("blocked event not committed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if err = blocked.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done = make(chan error, 1)
	go func() { done <- blocked.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch blocked on full stdout after interrupt")
	}

	// Reuse the still-full pipe to prove a slow reader can resume delivery.
	slow := exec.Command(bin, "stats", "watch", "--stats-dir", dir, "--json", "--domain", "slow.example.test")
	slow.Stdout = writeEnd
	slow.Stderr = os.Stderr
	if err = slow.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if slow.ProcessState == nil {
			_ = slow.Process.Kill()
			_ = slow.Wait()
		}
	}()
	time.Sleep(400 * time.Millisecond)
	before, err := stats.ReadStatus(context.Background(), dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	send("slow.example.test.")
	send("slow.example.test.")
	deadline = time.Now().Add(3 * time.Second)
	for {
		st, e := stats.ReadStatus(context.Background(), dir, time.Now())
		if e == nil && *st.Clients >= *before.Clients+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slow events not committed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err = io.CopyN(io.Discard, readEnd, int64(filled)); err != nil {
		t.Fatal(err)
	}
	slowLines := make(chan string, 3)
	go func() {
		sc := bufio.NewScanner(readEnd)
		for sc.Scan() {
			slowLines <- sc.Text()
		}
	}()
	var previous int64
	for i := 0; i < 2; i++ {
		select {
		case line := <-slowLines:
			var row struct {
				Event struct {
					ID   int64  `json:"id"`
					Name string `json:"name"`
				} `json:"event"`
			}
			if err := json.Unmarshal([]byte(line), &row); err != nil || row.Event.Name != "slow.example.test" || row.Event.ID <= previous {
				t.Fatalf("slow stream %q: %v", line, err)
			}
			previous = row.Event.ID
		case <-time.After(3 * time.Second):
			t.Fatal("slow stream did not resume")
		}
	}
	select {
	case line := <-slowLines:
		t.Fatalf("unexpected replay: %s", line)
	case <-time.After(300 * time.Millisecond):
	}
	if err = slow.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if err = slow.Wait(); err != nil {
		t.Fatal(err)
	}

	// Embedders retain ownership of their writer: Run waits for an in-flight
	// Write and returns only after it has finished.
	sink := &blockedWatchWriter{entered: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	var diagnostics bytes.Buffer
	embedded := make(chan int, 1)
	go func() {
		embedded <- cli.Run(ctx, []string{"stats", "watch", "--stats-dir", dir, "--json"}, sink, &diagnostics, "test")
	}()
	time.Sleep(400 * time.Millisecond)
	send("embedded.example.test.")
	select {
	case <-sink.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("embedded write did not start")
	}
	cancel()
	select {
	case <-embedded:
		t.Fatal("Run returned while its writer was blocked")
	case <-time.After(100 * time.Millisecond):
	}
	close(sink.release)
	select {
	case code := <-embedded:
		if code != 0 {
			t.Fatalf("embedded exit %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("embedded Run did not return")
	}

	shortDone := make(chan int, 1)
	var shortErr bytes.Buffer
	shortCtx, shortCancel := context.WithCancel(context.Background())
	defer shortCancel()
	go func() {
		shortDone <- cli.Run(shortCtx, []string{"stats", "watch", "--stats-dir", dir, "--json"}, shortWatchWriter{}, &shortErr, "test")
	}()
	time.Sleep(400 * time.Millisecond)
	send("short.example.test.")
	select {
	case code := <-shortDone:
		if code == 0 || !strings.Contains(shortErr.String(), "short write") {
			t.Fatalf("short write code=%d diagnostic=%q", code, shortErr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("short write was not reported")
	}

	// Follow two formats with identical selectors while delaying the readers.
	var children []*exec.Cmd
	streams := make([]<-chan string, 2)
	diags := make([]<-chan string, 2)
	for i, format := range []string{"json", "text"} {
		args := []string{"stats", "watch", "--stats-dir", dir, "--domain", "trace.example.test", "--network", "none", "--failures"}
		if format == "json" {
			args = append(args, "--json")
		}
		c := exec.Command(bin, args...)
		out, e := c.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		er, e := c.StderrPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		children = append(children, c)
		lines := make(chan string, 16)
		errs := make(chan string, 16)
		streams[i] = lines
		diags[i] = errs
		go func() {
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				lines <- sc.Text()
			}
		}()
		go func() {
			sc := bufio.NewScanner(er)
			for sc.Scan() {
				errs <- sc.Text()
			}
		}()
	}
	defer func() {
		for _, c := range children {
			if c.ProcessState == nil {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
		}
	}()
	time.Sleep(400 * time.Millisecond)
	send("ignore.example.test.")
	send("trace.example.test.")
	send("trace.example.test.")
	time.Sleep(400 * time.Millisecond)
	readLine := func(ch <-chan string) string {
		t.Helper()
		select {
		case line := <-ch:
			return line
		case <-time.After(3 * time.Second):
			t.Fatal("stream timeout")
			return ""
		}
	}
	for n, ch := range streams {
		var previous int64
		for i := 0; i < 2; i++ {
			line := readLine(ch)
			if !strings.Contains(line, "trace.example.test") {
				t.Fatalf("filtered stream: %s", line)
			}
			if n == 0 {
				var row struct {
					Event struct {
						ID int64 `json:"id"`
					} `json:"event"`
				}
				if err := json.Unmarshal([]byte(line), &row); err != nil || row.Event.ID <= previous {
					t.Fatalf("event order: %s %v", line, err)
				}
				previous = row.Event.ID
			}
		}
	}
	if err := stats.Clear(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	for _, ch := range diags {
		for {
			if strings.Contains(readLine(ch), "cleared") {
				break
			}
		}
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	server = nil
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w = nil
	for _, ch := range diags {
		for {
			if strings.Contains(readLine(ch), "stopped") {
				break
			}
		}
	}
	w, err = stats.Start(context.Background(), dir, stats.Options{})
	if err != nil {
		t.Fatal(err)
	}
	server, err = namely.ListenResolverWithObserver("udp", "127.0.0.1:0", namely.NewResolver(profile, namely.ResolveOptions{}), w.Observer())
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range diags {
		for {
			if strings.Contains(readLine(ch), "restarted") {
				break
			}
		}
	}
	send("trace.example.test.")
	for _, ch := range streams {
		if line := readLine(ch); !strings.Contains(line, "trace.example.test") {
			t.Fatalf("restart stream: %s", line)
		}
	}
	for _, c := range children {
		_ = c.Process.Signal(os.Interrupt)
		if err := c.Wait(); err != nil {
			t.Fatal(err)
		}
	}

}
