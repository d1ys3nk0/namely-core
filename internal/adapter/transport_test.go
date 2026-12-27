package adapter

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestExchangeRejectsUnsupportedTransport(t *testing.T) {
	q := dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA)
	if _, err := Exchange(context.Background(), "plain-http", "127.0.0.1:53", "", q); err == nil {
		t.Fatal("unsupported transport accepted")
	}
}

func TestExchangeUDPAndTCP(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			var addr string
			srv := &dns.Server{Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
				r := dnsutil.SetReply(q)
				if err := r.Pack(); err != nil {
					t.Error(err)
					return
				}
				if _, err := io.Copy(w, r); err != nil {
					t.Error(err)
				}
			})}
			if network == "udp" {
				pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				srv.PacketConn = pc
				addr = pc.LocalAddr().String()
			} else {
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				srv.Listener = ln
				srv.Net = "tcp"
				addr = ln.Addr().String()
			}
			go srv.ListenAndServe()
			defer srv.Shutdown(context.Background())
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			q := dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA)
			r, err := Exchange(ctx, network, addr, loopback(t), q)
			if err != nil || !r.Response {
				t.Fatalf("exchange: %v", err)
			}
		})
	}
}

func loopback(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "darwin" {
		return "lo0"
	}
	if runtime.GOOS == "linux" {
		return "lo"
	}
	t.Skip("interface binding unavailable")
	return ""
}

func TestExchangeRejectsMismatchedQuestion(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
		r := dnsutil.SetReply(q)
		r.Question[0].Header().Name = "other.test."
		if err := r.Pack(); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA)
	if _, err := Exchange(ctx, "udp", pc.LocalAddr().String(), loopback(t), q); err == nil {
		t.Fatal("mismatched question accepted")
	}
}

func TestDoHValidatesTLSAndDoesNotUseSystemDNS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("invalid DoH request")
			return
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		q := &dns.Msg{Data: append(make([]byte, 2), wire...)}
		if err := q.Unpack(); err != nil {
			t.Error(err)
			return
		}
		reply := dnsutil.SetReply(q)
		if err := reply.Pack(); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply.Data[2:])
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	endpoint := strings.Replace(srv.URL, "127.0.0.1", "example.com", 1) + "/dns-query"
	client, err := NewDoH(endpoint, srv.Listener.Addr().String(), roots)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	q := dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA)
	if _, err := client.Exchange(context.Background(), q); err != nil {
		t.Fatalf("valid TLS: %v", err)
	}
	bad, err := NewDoH(strings.Replace(endpoint, "example.com", "wrong.test", 1), srv.Listener.Addr().String(), roots)
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	q = dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA)
	if _, err := bad.Exchange(context.Background(), q); err == nil {
		t.Fatal("invalid TLS identity accepted")
	}
}

func TestTruncatedUDPIsRetriedOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	handler := func(truncated bool) dns.HandlerFunc {
		return func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
			r := dnsutil.SetReply(q)
			r.Truncated = truncated
			if err := r.Pack(); err != nil {
				t.Error(err)
				return
			}
			_, _ = io.Copy(w, r)
		}
	}
	udp := &dns.Server{PacketConn: pc, Handler: handler(true)}
	tcp := &dns.Server{Listener: ln, Net: "tcp", Handler: handler(false)}
	go udp.ListenAndServe()
	go tcp.ListenAndServe()
	defer udp.Shutdown(context.Background())
	defer tcp.Shutdown(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA)
	r, err := Exchange(ctx, "udp", ln.Addr().String(), loopback(t), q)
	if err != nil || r.Truncated {
		t.Fatalf("fallback: %v", err)
	}
}

func TestDoHCancellationAndBootstrapRestrictions(t *testing.T) {
	if _, err := NewDoH("http://example.test/dns-query", "127.0.0.1:443", nil); err == nil {
		t.Fatal("unencrypted DoH accepted")
	}
	if _, err := NewDoH("https://example.test/dns-query", "example.test:443", nil); err == nil {
		t.Fatal("hostname bootstrap accepted")
	}
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-release }))
	defer srv.Close()
	defer close(release)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client, err := NewDoH(strings.Replace(srv.URL, "127.0.0.1", "example.com", 1), srv.Listener.Addr().String(), roots)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.Exchange(ctx, dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA))
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request did not reach fixture")
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("cancelled exchange succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled exchange did not return")
	}
}

func TestDoHRejectsRedirect(t *testing.T) {
	reached := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		reached <- struct{}{}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	endpoint := strings.Replace(srv.URL, "127.0.0.1", "example.com", 1) + "/redirect"
	client, err := NewDoH(endpoint, srv.Listener.Addr().String(), roots)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Exchange(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.test.", dns.TypeA)); err == nil {
		t.Fatal("redirect accepted")
	}
	select {
	case <-reached:
		t.Fatal("redirect followed")
	default:
	}
}
