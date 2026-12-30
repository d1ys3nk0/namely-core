package namely

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

// PolicyServer serves one transport using an independent or shared Resolver.
type PolicyServer struct {
	server  *dns.Server
	address string
	done    chan struct{}
	cancel  context.CancelFunc
}

func (s *PolicyServer) Addr() string { return s.address }
func (s *PolicyServer) Close() error {
	s.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s.server.Shutdown(ctx)
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ListenResolver starts a UDP or TCP listener backed by r. It does not change system DNS.
func ListenResolver(network, address string, r *Resolver) (*PolicyServer, error) {
	return ListenResolverWithObserver(network, address, r, nil)
}

// ListenResolverWithObserver starts a policy listener using the optional shared
// observer. It does not change system DNS.
func ListenResolverWithObserver(network, address string, r *Resolver, observer *Observer) (*PolicyServer, error) {
	if r == nil {
		return nil, fmt.Errorf("nil resolver")
	}
	serverCtx, stop := context.WithCancel(context.Background())
	srv := &dns.Server{Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
		receipt := observer.receipt()
		var started time.Time
		eligible := eligibleQuestion(q)
		if observer != nil && eligible {
			started = time.Now()
			// Eligible early rejections are diverted here to record their actual
			// response and write outcome with the library's original wire behavior.
			if action := dns.DefaultMsgAcceptFunc(q); action != dns.MsgAccept {
				e := Observation{Name: canonical(q.Question[0].Header().Name), Type: dns.RRToType(q.Question[0])}
				q.Rcode = uint16(action)
				q.Authoritative, q.Response, q.Zero = false, true, false
				q.Options = dns.MsgOptionUnpackQuestion
				q.Reset()
				completePolicyReply(w, q, receipt, e, network, started)
				return
			}
		}
		call, cancel := context.WithCancel(ctx)
		defer cancel()
		stopCall := context.AfterFunc(serverCtx, cancel)
		defer stopCall()
		m := dnsutil.SetReply(q)
		m.RecursionAvailable = true
		var e Observation
		if !eligible {
			m.Rcode = dns.RcodeFormatError
			if observer != nil {
				receipt.generation.malformed.Add(1)
			}
		} else {
			h := q.Question[0].Header()
			qtype := dns.RRToType(q.Question[0])
			var diagnostics lookupDiagnostics
			var out *lookupDiagnostics
			if observer != nil {
				out = &diagnostics
			}
			result, err := r.resolveWithDiagnostics(call, h.Name, qtype, out, receipt)
			if observer != nil {
				e = Observation{Name: canonical(h.Name), Type: qtype, Route: canonical(diagnostics.Rule), Cache: diagnostics.Cache}
				if diagnostics.selectedForObservation {
					e.Network, e.Public = diagnostics.SelectedNetwork, diagnostics.SelectedPublic
				}
			}
			if err != nil {
				m.Rcode = dns.RcodeServerFailure
			} else {
				m.Rcode = result.Rcode
				// The authority belongs to the original name, not a rewritten upstream zone.
				if result.HasNegativeTTL && (result.Rcode == dns.RcodeNameError || result.Rcode == dns.RcodeSuccess && len(result.Addresses) == 0) {
					ttl := uint32(result.NegativeTTL / time.Second)
					m.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: h.Name, Class: dns.ClassINET, TTL: ttl}, SOA: rdata.SOA{Ns: ".", Mbox: ".", Minttl: ttl}}}
				}
				ttl := uint32(result.TTL / time.Second)
				for _, a := range result.Addresses {
					hdr := dns.Header{Name: h.Name, Class: dns.ClassINET, TTL: ttl}
					if a.Is4() {
						m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: rdata.A{Addr: a}})
					} else {
						m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: a}})
					}
				}
			}
		}
		if observer != nil && eligible {
			completePolicyReply(w, m, receipt, e, network, started)
		} else if m.Pack() == nil {
			_, _ = io.Copy(w, m)
		}
	})}
	if observer != nil {
		srv.MsgInvalidFunc = func(_ *dns.Msg, _ error) {
			observer.receipt().generation.malformed.Add(1)
		}
		srv.MsgAcceptFunc = func(q *dns.Msg) dns.MsgAcceptAction {
			if !q.Response && eligibleQuestion(q) {
				return dns.MsgAccept
			}
			action := dns.DefaultMsgAcceptFunc(q)
			if action != dns.MsgIgnore && action != dns.MsgAccept {
				observer.receipt().generation.malformed.Add(1)
			}
			return action
		}
	}
	var actual string
	switch network {
	case "udp":
		pc, err := net.ListenPacket("udp", address)
		if err != nil {
			stop()
			return nil, err
		}
		srv.PacketConn = pc
		actual = pc.LocalAddr().String()
	case "tcp":
		ln, err := net.Listen("tcp", address)
		if err != nil {
			stop()
			return nil, err
		}
		srv.Listener = ln
		srv.Net = "tcp"
		actual = ln.Addr().String()
	default:
		stop()
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	s := &PolicyServer{server: srv, address: actual, done: make(chan struct{}), cancel: stop}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func(context.Context) { close(ready) }
	go func() { defer close(s.done); _ = srv.ListenAndServe() }()
	select {
	case <-ready:
		return s, nil
	case <-s.done:
		stop()
		return nil, fmt.Errorf("listener stopped before ready")
	}
}

func eligibleQuestion(q *dns.Msg) bool {
	return len(q.Question) == 1 && q.Question[0].Header().Class == dns.ClassINET
}

func completePolicyReply(w dns.ResponseWriter, m *dns.Msg, receipt observationReceipt, e Observation, network string, started time.Time) {
	err := m.Pack()
	prepared := time.Now()
	e.Elapsed = prepared.Sub(started)
	e.Kind, e.Transport = ObservationClient, network
	e.Rcode, e.Result = m.Rcode, observationResult(m)
	if err == nil {
		_, err = io.Copy(w, m)
	}
	e.Timestamp = time.Now().UTC()
	e.DeliveryFailed = err != nil
	receipt.publish(e)
}
