package main

import (
	"bufio"
	"context"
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
	"github.com/d1ys3nk0/namely-core/internal/adapter"
)

func TestExecutableServeAndSignal(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("binding unsupported")
	}
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "namely")
	build := exec.Command("go", "build", "-o", binary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	profile := filepath.Join(dir, "profile.yml")
	if err := os.WriteFile(profile, []byte("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "serve", "-config", profile, "-listen", "127.0.0.1:0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			<-done
		}
	})
	lines := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		if scanner.Scan() {
			lines <- scanner.Text()
		} else {
			lines <- ""
		}
	}()
	var line string
	select {
	case line = <-lines:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not report readiness")
	}
	if !strings.HasPrefix(line, "listening ") {
		t.Fatalf("readiness %q", line)
	}
	address := strings.TrimPrefix(line, "listening ")
	for _, network := range []string{"udp", "tcp"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		reply, err := adapter.Exchange(ctx, network, address, iface, dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeTXT))
		cancel()
		if err != nil || reply.Rcode != dns.RcodeServerFailure {
			t.Fatalf("%s query: reply=%v error=%v", network, reply, err)
		}
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit: %v, stderr: %s", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not exit after SIGTERM")
	}
}

func TestExecutableVersionIncludesRevision(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "namely")
	build := exec.Command("go", "build", "-ldflags", "-X main.version=v0.1.0-rc.1 -X main.revision=abc123", "-o", binary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := exec.Command(binary, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "v0.1.0-rc.1") || !strings.Contains(string(out), "abc123") {
		t.Fatalf("version: %q, error: %v", out, err)
	}
}
