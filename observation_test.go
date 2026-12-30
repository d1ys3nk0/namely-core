package namely_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	namely "github.com/d1ys3nk0/namely-core"
)

func loopback(t *testing.T) string {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		return "lo0"
	case "linux":
		return "lo"
	default:
		t.Skip("interface binding unsupported")
		return ""
	}
}

func startUpstream(t *testing.T, udp bool, address string, handler dns.HandlerFunc) string {
	t.Helper()
	ready := make(chan struct{})
	s := &dns.Server{Handler: handler, NotifyStartedFunc: func(context.Context) { close(ready) }}
	if udp {
		conn, err := net.ListenPacket("udp4", address)
		if err != nil {
			t.Fatal(err)
		}
		s.PacketConn = conn
		address = conn.LocalAddr().String()
	} else {
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		s.Listener, s.Net = listener, "tcp"
		address = listener.Addr().String()
	}
	stopped := make(chan error, 1)
	go func() { stopped <- s.ListenAndServe() }()
	select {
	case <-ready:
	case err := <-stopped:
		t.Fatalf("upstream failed to start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.Shutdown(ctx)
		select {
		case <-stopped:
		case <-ctx.Done():
			t.Error(ctx.Err())
		}
	})
	return address
}

func replyWith(w dns.ResponseWriter, m *dns.Msg) {
	if m.Pack() == nil {
		_, _ = io.Copy(w, m)
	}
}

func question(name string, qtype uint16) *dns.Msg {
	q := dnsutil.SetQuestion(new(dns.Msg), name, qtype)
	q.ID = 123
	return q
}

func receiveReply(network, address string, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	m, _, err := dns.NewClient().ExchangeWithConn(ctx, q, conn)
	return m, err
}

func withListener(t *testing.T, transport string, r *namely.Resolver, o *namely.Observer) *namely.PolicyServer {
	t.Helper()
	var s *namely.PolicyServer
	var err error
	if o == nil {
		s, err = namely.ListenResolver(transport, "127.0.0.1:0", r)
	} else {
		s, err = namely.ListenResolverWithObserver(transport, "127.0.0.1:0", r, o)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func nextObservation(t *testing.T, o *namely.Observer) namely.Observation {
	t.Helper()
	select {
	case e := <-o.Events():
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("observation did not arrive")
		return namely.Observation{}
	}
}

func TestPolicyObservationsPreserveReplies(t *testing.T) {
	iface := loopback(t)
	endpoint := startUpstream(t, true, "127.0.0.1:0", func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		m := dnsutil.SetReply(q)
		switch name := q.Question[0].Header().Name; name {
		case "answer.example.test.":
			m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr("8.8.8.8")}}}
		case "absent.example.test.":
			m.Rcode = dns.RcodeNameError
		case "refused.example.test.":
			m.Rcode = dns.RcodeRefused
		}
		replyWith(w, m)
	})
	p, err := namely.ParseProfile(strings.NewReader("version: 1\nresolver: 127.0.0.1\nnetworks: []\nroutes: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			opts := namely.ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface, Clock: func() time.Time { return time.Unix(100, 0) }}
			r := namely.NewResolver(p, opts)
			o := namely.NewObserver(16, 5)
			plain := withListener(t, transport, namely.NewResolver(p, opts), nil)
			observed := withListener(t, transport, r, o)
			for _, tc := range []struct {
				name, cache, result string
				qtype, rcode        uint16
				attempt             bool
			}{
				{"Answer", "miss", "answer", dns.TypeA, dns.RcodeSuccess, true},
				{"Answer", "hit", "answer", dns.TypeA, dns.RcodeSuccess, false},
				{"nodata", "miss", "nodata", dns.TypeA, dns.RcodeSuccess, true},
				{"absent", "miss", "nxdomain", dns.TypeA, dns.RcodeNameError, true},
				{"refused", "miss", "other", dns.TypeA, dns.RcodeRefused, true},
				{"unsupported", "miss", "servfail", dns.TypeHTTPS, dns.RcodeServerFailure, false},
				{"signatures", "", "other", dns.TypeRRSIG, dns.RcodeFormatError, false},
			} {
				name := tc.name + ".example.test."
				want, err := receiveReply(transport, plain.Addr(), question(name, tc.qtype))
				if err != nil {
					t.Fatal(err)
				}
				got, err := receiveReply(transport, observed.Addr(), question(name, tc.qtype))
				if err != nil {
					t.Fatal(err)
				}
				if got.Rcode != tc.rcode || !bytes.Equal(want.Data, got.Data) {
					t.Fatalf("%s: plain %x, observed %x (rcode %d)", name, want.Data, got.Data, got.Rcode)
				}
				if tc.attempt {
					e := nextObservation(t, o)
					if e.Kind != namely.ObservationAttempt || e.Generation != 5 || e.Transport != "udp" || e.Network != "public" || !e.Public || e.Name != "" {
						t.Fatalf("%s: upstream attempt %+v", name, e)
					}
				}
				e := nextObservation(t, o)
				public := tc.attempt || tc.cache == "hit"
				if e.Kind != namely.ObservationClient || e.Generation != 5 || e.Name != strings.ToLower(strings.TrimSuffix(name, ".")) || e.Type != tc.qtype || e.Transport != transport || e.Route != "" || e.Cache != tc.cache || e.Result != tc.result || e.Rcode != tc.rcode || e.Public != public || (e.Network == "public") != public || e.DeliveryFailed || e.Elapsed <= 0 || e.Timestamp.IsZero() {
					t.Fatalf("%s: client receipt %+v", name, e)
				}
			}
			if _, err := r.Resolve(context.Background(), "direct.example.test.", dns.TypeA); err != nil {
				t.Fatal(err)
			}
			select {
			case e := <-o.Events():
				t.Fatalf("direct resolution emitted %+v", e)
			default:
			}
		})
	}
}

func TestPolicyObservationsSeparateServiceAttempts(t *testing.T) {
	iface := loopback(t)
	for _, capacity := range []int{8, 1} {
		t.Run(map[int]string{8: "draining", 1: "blocked"}[capacity], func(t *testing.T) {
			upstreamReceipts := make(chan string, 8)
			handler := func(transport string) dns.HandlerFunc {
				return func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
					name := q.Question[0].Header().Name
					upstreamReceipts <- transport + " " + name
					m := dnsutil.SetReply(q)
					h := dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}
					switch name {
					case "identity.example.test.":
						m.Answer = []dns.RR{&dns.A{Hdr: h, A: rdata.A{Addr: netip.MustParseAddr("127.0.0.44")}}}
					case "original.inside.test.":
						if transport == "udp" {
							m.Truncated = true
						} else {
							m.Answer = []dns.RR{&dns.CNAME{Hdr: h, CNAME: rdata.CNAME{Target: "alias.inside.test."}}}
						}
					}
					replyWith(w, m)
				}
			}
			endpoint := startUpstream(t, false, "127.0.0.1:0", handler("tcp"))
			startUpstream(t, true, endpoint, handler("udp"))
			p := namely.Profile{
				Version: 1, Resolver: "127.0.0.1",
				Networks: []namely.Network{{Name: "public", Resolver: "127.0.0.1", CIDRs: []string{"127.0.0.0/8"},
					Identity: namely.Identity{DNSRecord: &namely.DNSRecord{Name: "identity.example.test", Value: "127.0.0.44"}}}},
				Routes: []namely.Route{
					{Domain: "*.EXAMPLE.TEST.", Via: map[string]string{"public": "*.inside.test"}},
					{Domain: "original.example.test", Via: map[string]string{}},
				},
			}
			r := namely.NewResolver(p, namely.ResolveOptions{Interfaces: []string{iface}, NetworkEndpoints: map[string]string{"public": endpoint}, PublicEndpoint: endpoint, PublicInterface: iface})
			o := namely.NewObserver(capacity, 4)
			s := withListener(t, "udp", r, o)
			m, err := receiveReply("udp", s.Addr(), question("Original.Example.Test.", dns.TypeA))
			if err != nil || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
				t.Fatalf("reply = %v, %v", m, err)
			}
			for _, want := range []string{"udp identity.example.test.", "udp original.inside.test.", "tcp original.inside.test.", "udp alias.inside.test."} {
				select {
				case got := <-upstreamReceipts:
					if got != want {
						t.Fatalf("upstream got %q, want %q", got, want)
					}
				default:
					t.Fatalf("missing upstream receipt %q", want)
				}
			}
			if capacity == 1 {
				// Check overflow before draining. Receipt publication follows the wire write.
				want := namely.ObservationCounters{Generation: 4, DroppedClients: 1, DroppedAttempts: 2}
				waitForCounters(t, o, want)
			}
			transports := []string{"udp", "tcp", "udp"}
			if capacity == 1 {
				transports = transports[:1]
			}
			for _, transport := range transports {
				e := nextObservation(t, o)
				if e.Kind != namely.ObservationAttempt || e.Generation != 4 || e.Transport != transport || e.Network != "public" || e.Public || e.Name != "" {
					t.Fatalf("private service attempt %+v", e)
				}
			}
			if capacity > 1 {
				e := nextObservation(t, o)
				if e.Kind != namely.ObservationClient || e.Name != "original.example.test" || e.Route != "*.example.test" || e.Network != "public" || e.Public || e.Result != "nodata" {
					t.Fatalf("rewritten receipt %+v", e)
				}
			}
			select {
			case e := <-o.Events():
				t.Fatalf("unexpected extra observation %+v", e)
			default:
			}
		})
	}
}

func waitForCounters(t *testing.T, o *namely.Observer, want namely.ObservationCounters) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for got := o.Counters(); got != want; got = o.Counters() {
		if time.Now().After(deadline) {
			t.Fatalf("counters %+v, want %+v", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPolicyObservationsCountMalformedSeparately(t *testing.T) {
	r := namely.NewResolver(namely.Profile{}, namely.ResolveOptions{})
	o := namely.NewObserver(4, 3)
	for _, transport := range []string{"udp", "tcp"} {
		plain := withListener(t, transport, r, nil)
		s := withListener(t, transport, r, o)
		for _, kind := range []string{"wrong class", "multiple questions"} {
			q := question("example.test.", dns.TypeA)
			if kind == "wrong class" {
				q.Question[0].Header().Class = dns.ClassCHAOS
			}
			if err := q.Pack(); err != nil {
				t.Fatal(err)
			}
			wire := q.Data
			if kind == "multiple questions" {
				second := question("second.example.test.", dns.TypeA)
				if err := second.Pack(); err != nil {
					t.Fatal(err)
				}
				wire = append(wire, second.Data[14:]...)
				binary.BigEndian.PutUint16(wire[:2], uint16(len(wire)-2))
				binary.BigEndian.PutUint16(wire[6:8], 2)
			}
			want, baselineErr := rawReply(transport, plain.Addr(), wire)
			m, err := rawReply(transport, s.Addr(), wire)
			if kind == "multiple questions" && readTimeout(baselineErr) && readTimeout(err) {
				// The library may discard the malformed message without a reply.
				continue
			}
			if baselineErr != nil {
				t.Fatalf("%s %s: baseline error %v", transport, kind, baselineErr)
			}
			if err != nil || len(m) < 12 || uint16(m[3]&15) != dns.RcodeFormatError || !bytes.Equal(m, want) {
				t.Fatalf("%s %s: baseline %x, reply %x, error %v", transport, kind, want, m, err)
			}
		}
		conn, err := net.Dial(transport, s.Addr())
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte{123}
		if transport == "tcp" {
			payload = []byte{0, 1, 123}
		}
		_, err = conn.Write(payload)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	waitForCounters(t, o, namely.ObservationCounters{Generation: 3, Malformed: 6})
	select {
	case e := <-o.Events():
		t.Fatalf("malformed message emitted %+v", e)
	default:
	}
}

func readTimeout(err error) bool {
	netErr, ok := err.(net.Error)
	return ok && netErr.Timeout()
}

// Compare raw replies for malformed queries since the library's existing error
// replies may themselves fail to decode as full DNS messages.
func rawReply(transport, address string, wire []byte) ([]byte, error) {
	conn, err := net.DialTimeout(transport, address, time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, err
	}
	if transport == "tcp" {
		if _, err := conn.Write(wire); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, err := io.ReadFull(conn, b)
		return b, err
	}
	if _, err := conn.Write(wire[2:]); err != nil {
		return nil, err
	}
	b := make([]byte, 1500)
	n, err := conn.Read(b)
	return b[:n], err
}

func TestPolicyObservationsKeepReceiptGenerationAcrossResolverRetries(t *testing.T) {
	iface := loopback(t)
	upstreamReceipts := make(chan chan struct{}, 4)
	stopFixture := make(chan struct{})
	endpoint := startUpstream(t, true, "127.0.0.1:0", func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
		allowed := make(chan struct{})
		upstreamReceipts <- allowed
		select {
		case <-allowed:
			replyWith(w, dnsutil.SetReply(q))
		case <-stopFixture:
		}
	})
	defer close(stopFixture)
	clockReads := make(chan struct{}, 10)
	clock := func() time.Time {
		select {
		case clockReads <- struct{}{}:
		default:
		}
		return time.Unix(100, 0)
	}
	r := namely.NewResolver(namely.Profile{Version: 1, Resolver: "127.0.0.1"}, namely.ResolveOptions{PublicEndpoint: endpoint, PublicInterface: iface, Clock: clock})
	o := namely.NewObserver(8, 4)
	udp := withListener(t, "udp", r, o)
	tcp := withListener(t, "tcp", r, o)
	responses := make(chan error, 2)
	query := func(transport, address string) {
		m, err := receiveReply(transport, address, question("retry.example.test.", dns.TypeA))
		if err == nil && m.Rcode != dns.RcodeSuccess {
			err = fmt.Errorf("reply rcode %d", m.Rcode)
		}
		responses <- err
	}
	arrival := func() chan struct{} {
		select {
		case allowed := <-upstreamReceipts:
			return allowed
		case <-time.After(2 * time.Second):
			t.Fatal("upstream request did not arrive")
			return nil
		}
	}
	go query("udp", udp.Addr())
	first := arrival()
	if !o.AdvanceGeneration(5) || o.AdvanceGeneration(4) {
		t.Fatal("generation failed to advance monotonically")
	}
	r.Invalidate()
	second := arrival()
	close(first)
	for len(clockReads) > 0 {
		<-clockReads
	}
	go query("tcp", tcp.Addr())
	select {
	case <-clockReads:
		// The resolver reads its clock under the lock before joining the flight.
	case <-time.After(2 * time.Second):
		t.Fatal("TCP caller did not enter resolver")
	}
	close(second)
	for range 2 {
		if err := <-responses; err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		e := nextObservation(t, o)
		if e.Kind != namely.ObservationAttempt || e.Generation != 4 {
			t.Fatalf("flight attempt after generation switch %+v", e)
		}
	}
	want := map[string]struct {
		generation uint64
		cache      string
	}{"udp": {4, "miss"}, "tcp": {5, "joined"}}
	for range 2 {
		e := nextObservation(t, o)
		expected, ok := want[e.Transport]
		if !ok || e.Kind != namely.ObservationClient || e.Generation != expected.generation || e.Cache != expected.cache || e.Network != "public" || !e.Public || e.Result != "nodata" {
			t.Fatalf("invalidated or joined receipt %+v", e)
		}
		delete(want, e.Transport)
	}
	if got := o.Counters(); got != (namely.ObservationCounters{Generation: 5}) {
		t.Fatalf("new generation counters %+v", got)
	}
}

func TestPolicyObservationsAttributeMixedDirectAndListenerFlights(t *testing.T) {
	iface := loopback(t)
	for _, owner := range []string{"direct", "listener"} {
		t.Run(owner+" starts", func(t *testing.T) {
			var attempts atomic.Int32
			arrived, finish, stop := make(chan struct{}), make(chan struct{}), make(chan struct{})
			endpoint := startUpstream(t, true, "127.0.0.1:0", func(_ context.Context, w dns.ResponseWriter, q *dns.Msg) {
				if attempts.Add(1) == 1 {
					close(arrived)
				}
				select {
				case <-finish:
					m := dnsutil.SetReply(q)
					m.Rcode = dns.RcodeNameError
					replyWith(w, m)
				case <-stop:
				}
			})
			defer close(stop)
			var waitingForJoin atomic.Bool
			joinEntered := make(chan struct{})
			clock := func() time.Time {
				if waitingForJoin.Swap(false) {
					// The owner cannot finish while the joiner's resolver lock is held.
					close(joinEntered)
				}
				return time.Unix(100, 0)
			}
			r := namely.NewResolver(namely.Profile{Version: 1, Resolver: "127.0.0.1"}, namely.ResolveOptions{
				PublicEndpoint: endpoint, PublicInterface: iface, Clock: clock,
			})
			o := namely.NewObserver(4, 9)
			s := withListener(t, "udp", r, o)
			const name = "mixed.example.test."
			type outcome struct {
				rcode uint16
				cache string
				err   error
			}
			directReply, listenerReply := make(chan outcome, 1), make(chan outcome, 1)
			direct := func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				result, diagnostics, err := r.ResolveWithDiagnostics(ctx, name, dns.TypeA)
				directReply <- outcome{result.Rcode, diagnostics.Cache, err}
			}
			listener := func() {
				m, err := receiveReply("udp", s.Addr(), question(name, dns.TypeA))
				if err != nil {
					listenerReply <- outcome{err: err}
					return
				}
				listenerReply <- outcome{rcode: m.Rcode}
			}
			start, join := direct, listener
			wantDirectCache, wantListenerCache := "miss", "joined"
			if owner == "listener" {
				start, join = listener, direct
				wantDirectCache, wantListenerCache = "joined", "miss"
			}
			go start()
			select {
			case <-arrived:
			case <-time.After(2 * time.Second):
				t.Fatal("initiating query did not reach upstream")
			}
			waitingForJoin.Store(true)
			go join()
			select {
			case <-joinEntered:
			case <-time.After(2 * time.Second):
				t.Fatal("second query did not enter the resolver")
			}
			close(finish)
			if result := <-directReply; result.err != nil || result.rcode != dns.RcodeNameError || result.cache != wantDirectCache {
				t.Fatalf("direct reply %+v, want NXDOMAIN and %s", result, wantDirectCache)
			}
			if result := <-listenerReply; result.err != nil || result.rcode != dns.RcodeNameError {
				t.Fatalf("listener reply %+v, want NXDOMAIN", result)
			}
			if got := attempts.Load(); got != 1 {
				t.Fatalf("shared work produced %d upstream packets, want one", got)
			}
			if owner == "listener" {
				e := nextObservation(t, o)
				if e.Kind != namely.ObservationAttempt || e.Generation != 9 || e.Transport != "udp" || e.Network != "public" || !e.Public {
					t.Fatalf("listener flight produced attempt %+v", e)
				}
			}
			e := nextObservation(t, o)
			if e.Kind != namely.ObservationClient || e.Generation != 9 || e.Name != "mixed.example.test" || e.Cache != wantListenerCache || e.Result != "nxdomain" || e.Network != "public" || !e.Public {
				t.Fatalf("mixed shared flight produced client observation %+v", e)
			}
			select {
			case e := <-o.Events():
				t.Fatalf("shared work produced extra observation %+v", e)
			default:
			}
		})
	}
}
