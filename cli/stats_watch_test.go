package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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
	defer w.Close()
	profile, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := namely.ListenResolverWithObserver("udp", "127.0.0.1:0", namely.NewResolver(profile, namely.ResolveOptions{}), w.Observer())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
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
	for {
		_, err = syscall.Write(fd, fill)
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
	blocked := exec.Command(bin, "stats", "watch", "--stats-dir", dir, "--json")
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

}
