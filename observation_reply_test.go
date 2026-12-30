package namely

import (
	"io"
	"net"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

type failedPolicyWriter struct {
	dns.ResponseWriter
	writes int
}

func (*failedPolicyWriter) Conn() net.Conn { return nil }
func (*failedPolicyWriter) Close() error   { return nil }
func (w *failedPolicyWriter) Write([]byte) (int, error) {
	w.writes++
	return 0, io.ErrClosedPipe
}

func TestPolicyReplyObservesKnownWriteFailureOnce(t *testing.T) {
	o := NewObserver(2, 8)
	q := dnsutil.SetQuestion(new(dns.Msg), "absent.example.test.", dns.TypeA)
	m := dnsutil.SetReply(q)
	m.Rcode = dns.RcodeNameError
	w := &failedPolicyWriter{}
	completePolicyReply(w, m, o.receipt(), Observation{Name: "absent.example.test", Type: dns.TypeA}, "tcp", time.Now())
	if w.writes != 1 {
		t.Fatalf("attempted writes %d, want one", w.writes)
	}
	select {
	case e := <-o.Events():
		if e.Kind != ObservationClient || e.Generation != 8 || e.Result != "nxdomain" || e.Rcode != dns.RcodeNameError || !e.DeliveryFailed {
			t.Fatalf("failed delivery yielded %+v", e)
		}
	default:
		t.Fatal("failed delivery produced no client observation")
	}
	select {
	case e := <-o.Events():
		t.Fatalf("failed delivery produced extra observation %+v", e)
	default:
	}
	if got := o.Counters(); got != (ObservationCounters{Generation: 8}) {
		t.Fatalf("failed delivery changed malformed or overflow counters: %+v", got)
	}
}
