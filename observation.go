package namely

import (
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"
)

// ObservationKind distinguishes listener receipts from service exchange attempts.
type ObservationKind string

const (
	ObservationClient  ObservationKind = "client"
	ObservationAttempt ObservationKind = "attempt"
)

// Observation contains only analytics dimensions. Timestamp is UTC. Client
// observations record completion and the elapsed preparation time, excluding the
// response write. DeliveryFailed reports packing errors and errors returned by
// the listener's writer. An asynchronously queued UDP write may report success
// before the socket send.
// Route and Network are empty when unmatched or unselected. Public distinguishes
// the public resolver from a private network named public. Attempts report only
// Kind, Generation, Timestamp, Transport, Network and Public. They are emitted
// when listener-originated resolver work starts a service dial or DoH request.
// Directly initiated work remains excluded even when a listener joins it.
type Observation struct {
	Kind           ObservationKind
	Generation     uint64
	Timestamp      time.Time
	Name           string
	Type           uint16
	Transport      string
	Route          string
	Network        string
	Public         bool
	Cache          string
	Result         string
	Rcode          uint16
	Elapsed        time.Duration
	DeliveryFailed bool
}

// ObservationCounters tracks malformed messages and queue overflow for the
// current generation. Each lost client or attempt record increments its own count.
type ObservationCounters struct {
	Generation      uint64
	Malformed       uint64
	DroppedClients  uint64
	DroppedAttempts uint64
}

type observationGeneration struct {
	id              uint64
	malformed       atomic.Uint64
	droppedClients  atomic.Uint64
	droppedAttempts atomic.Uint64
}

// Observer is a bounded, nonblocking observation queue shared by policy listeners.
// Construct it with NewObserver. Its records can contain sensitive DNS names.
type Observer struct {
	events     chan Observation
	generation atomic.Pointer[observationGeneration]
}

// NewObserver makes an observer. Nonpositive capacity is treated as one record.
func NewObserver(capacity int, generation uint64) *Observer {
	o := &Observer{events: make(chan Observation, max(1, capacity))}
	o.generation.Store(&observationGeneration{id: generation})
	return o
}

// Events returns the queue for a single consumer. The channel stays open when
// listeners close so the consumer can drain it after coordinating shutdown.
func (o *Observer) Events() <-chan Observation { return o.events }

// Counters reads the counters for one generation without waiting for producers.
func (o *Observer) Counters() ObservationCounters {
	g := o.generation.Load()
	return ObservationCounters{g.id, g.malformed.Load(), g.droppedClients.Load(), g.droppedAttempts.Load()}
}

// AdvanceGeneration switches new receipts and counters to the supplied generation.
// It returns false for a generation that is already current or has been passed.
// In-flight and queued records keep their old tags. The consumer must compare
// the tag with the authoritative storage generation before committing a record.
func (o *Observer) AdvanceGeneration(generation uint64) bool {
	next := &observationGeneration{id: generation}
	for current := o.generation.Load(); generation > current.id; current = o.generation.Load() {
		if o.generation.CompareAndSwap(current, next) {
			return true
		}
	}
	return false
}

// observationReceipt holds the generation for one listener receipt and for any
// upstream work this receipt starts. Joined readers publish only their receipt.
type observationReceipt struct {
	observer   *Observer
	generation *observationGeneration
}

func (o *Observer) receipt() observationReceipt {
	if o == nil {
		return observationReceipt{}
	}
	return observationReceipt{o, o.generation.Load()}
}

func (r observationReceipt) publish(e Observation) {
	e.Generation = r.generation.id
	select {
	case r.observer.events <- e:
	default:
		if e.Kind == ObservationClient {
			r.generation.droppedClients.Add(1)
		} else {
			r.generation.droppedAttempts.Add(1)
		}
	}
}

func (r observationReceipt) attempts(source string) func(string) {
	if r.observer == nil {
		return nil
	}
	return func(transport string) {
		r.publish(Observation{
			Kind: ObservationAttempt, Timestamp: time.Now().UTC(), Transport: transport,
			Network: diagnosticSource(source), Public: source == publicSource,
		})
	}
}

func observationResult(m *dns.Msg) string {
	switch m.Rcode {
	case dns.RcodeSuccess:
		if len(m.Answer) != 0 {
			return "answer"
		}
		return "nodata"
	case dns.RcodeNameError:
		return "nxdomain"
	case dns.RcodeServerFailure:
		return "servfail"
	default:
		return "other"
	}
}
