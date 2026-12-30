package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	namely "github.com/d1ys3nk0/namely-core"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
	"github.com/d1ys3nk0/namely-core/internal/stats"
)

type readinessOutput chan string

func (r readinessOutput) Write(p []byte) (int, error) { r <- string(p); return len(p), nil }

type closeNotification struct {
	*stats.Writer
	closed chan error
}

func (w closeNotification) Close() error {
	err := w.Writer.Close()
	w.closed <- err
	return err
}

func TestServeAnswersWhileAnalyticsStartupIsStalled(t *testing.T) {
	iface := "lo"
	if runtime.GOOS == "darwin" {
		iface = "lo0"
	} else if runtime.GOOS != "linux" {
		t.Skip("loopback binding unsupported")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(root, "profile.yml")
	if err := os.WriteFile(profile, []byte("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		m := dnsutil.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 30}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		if m.Pack() == nil {
			_, _ = io.Copy(w, m)
		}
	})}
	go upstream.ListenAndServe()
	defer upstream.Shutdown(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	closed := make(chan error, 1)
	start := func(_ context.Context, path string, o stats.Options) (analyticsWriter, error) {
		<-release
		w, err := stats.Start(context.Background(), path, o)
		if err != nil {
			closed <- err
			return nil, err
		}
		return closeNotification{w, closed}, nil
	}
	var diagnostic bytes.Buffer
	ready, done := make(readinessOutput, 1), make(chan int, 1)
	dir := filepath.Join(root, "analytics")
	go func() {
		done <- runWithOptions(ctx, []string{"serve", "--config", profile, "--listen", "127.0.0.1:0", "--stats-dir", dir}, ready, &diagnostic, "test", namely.ResolveOptions{PublicEndpoint: pc.LocalAddr().String(), PublicInterface: iface}, start)
	}()
	var line string
	select {
	case line = <-ready:
	case <-time.After(4 * time.Second):
		t.Fatal("DNS readiness blocked on analytics")
	}
	addr := strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	query := func() {
		t.Helper()
		request, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		msg, err := adapter.Exchange(request, "tcp", addr, iface, dnsutil.SetQuestion(new(dns.Msg), "startup.example.test.", dns.TypeA))
		if err != nil || msg.Rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || !strings.Contains(msg.Answer[0].String(), "8.8.8.8") {
			t.Fatalf("DNS answer: %v %v", msg, err)
		}
	}
	query()
	close(release)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("late writer not closed")
	}
	query()
	cancel()
	if code := <-done; code != 0 || !strings.Contains(diagnostic.String(), "startup abandoned") {
		t.Fatalf("exit %d: %s", code, &diagnostic)
	}
	status, err := stats.ReadStatus(context.Background(), dir, time.Now())
	if err != nil || status.Active || *status.Clients != 0 {
		t.Fatalf("late writer status: %+v %v", status, err)
	}
}
