package namely_test

import (
	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	namely "github.com/d1ys3nk0/namely-core"
)

func TestCancellation(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = namely.Lookup(ctx, pc.LocalAddr().String(), "example.test.", loopbackInterface(t))
	if err == nil || ctx.Err() != context.DeadlineExceeded || time.Since(start) > time.Second {
		t.Fatalf("cancellation: %v after %v", err, time.Since(start))
	}
}

func TestLookupAndListeners(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	fixture := &dns.Server{PacketConn: upstream, Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
		m := dnsutil.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.42")}}}
		if err := m.Pack(); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.Copy(w, m); err != nil {
			t.Error(err)
		}
	})}
	go fixture.ListenAndServe()
	defer fixture.Shutdown(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := namely.Lookup(ctx, upstream.LocalAddr().String(), "service.example.", loopbackInterface(t))
	if err != nil || got.String() != "192.0.2.42" {
		t.Fatalf("direct: %v %v", got, err)
	}
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			srv, err := namely.Listen(network, "127.0.0.1:0", upstream.LocalAddr().String(), loopbackInterface(t))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := srv.Close(); err != nil {
					t.Errorf("shutdown: %v", err)
				}
			})
			resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, srv.Addr())
			}}
			ips, err := resolver.LookupIP(ctx, "ip4", "service.example")
			if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.42" {
				t.Fatalf("listener: %v %v", ips, err)
			}
		})
	}
}

func TestDarwinInterfaceBinding(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("IP_BOUND_IF is Darwin-specific")
	}
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var bound int
	dialer := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var controlErr error
		if err := raw.Control(func(fd uintptr) {
			controlErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, iface.Index)
			if controlErr == nil {
				bound, controlErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, 25)
			}
		}); err != nil {
			return err
		}
		return controlErr
	}}
	conn, err := dialer.DialContext(context.Background(), "udp4", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if bound != iface.Index {
		t.Fatalf("bound interface %d, want %d", bound, iface.Index)
	}
	if _, err := conn.Write([]byte("proof")); err != nil {
		t.Fatal(err)
	}
	if err := pc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, peer, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "proof" || !peer.(*net.UDPAddr).IP.IsLoopback() {
		t.Fatalf("packet %q from %v: %v", buf[:n], peer, err)
	}
}

func loopbackInterface(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "darwin" {
		return "lo0"
	}
	if runtime.GOOS == "linux" {
		return "lo"
	}
	t.Skip("interface binding not implemented on this platform")
	return ""
}

func TestRejectsMissingInterface(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, err = namely.Lookup(ctx, pc.LocalAddr().String(), "example.test.", "namely-interface-does-not-exist")
	if err == nil || !strings.Contains(err.Error(), "namely-interface-does-not-exist") {
		t.Fatalf("missing interface error: %v", err)
	}
	if err := pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, _, err = pc.ReadFrom(make([]byte, 512))
	if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatalf("unexpected packet or read error: %v", err)
	}
}
