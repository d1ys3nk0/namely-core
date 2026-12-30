package namely

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/d1ys3nk0/namely-core/internal/adapter"
)

// ResolveOptions supplies transient runtime facts. Empty Interfaces discovers host interfaces.
// Endpoint overrides are useful for embedded deployments and local fixtures; their IPs must match the profile.
type ResolveOptions struct {
	Interfaces       []string
	NetworkEndpoints map[string]string
	PublicEndpoint   string
	PublicInterface  string
	PublicBootstrap  string
	Roots            *x509.CertPool
	Timeout          time.Duration
	// Clock supplies the current time for leases and cache expiry. Nil uses time.Now.
	Clock func() time.Time
}

// Resolution contains the response code and addresses under the original canonical name.
type Resolution struct {
	Name              string
	Rcode             uint16
	Addresses         []netip.Addr
	TTL               time.Duration
	HasTTL            bool
	NegativeTTL       time.Duration
	HasNegativeTTL    bool
	AuthenticatedData bool
}

// DiagnosticEvent describes a decision without including query names or endpoints.
type DiagnosticEvent struct {
	Network string
	Public  bool
	Cause   string
}

// Diagnostics describes one lookup. Rule is the first matched route pattern, or empty
// when no rule matched. Cache is miss, hit, or joined. Public selection is "public".
type Diagnostics struct {
	Rule            string
	SelectedNetwork string
	SelectedPublic  bool
	Cache           string
	LeaseRemaining  time.Duration
	Events          []DiagnosticEvent
}

func diagnosticRule(p Profile, name string) string {
	name = canonical(name)
	for _, route := range p.Routes {
		if _, ok := routeMatch(route.Domain, name); ok {
			return route.Domain
		}
	}
	return ""
}
func diagnosticSource(source string) string {
	if source == publicSource {
		return "public"
	}
	return source
}

// A policy label can be tentative in the diagnostic trace (for instance,
// public fallback before endpoint setup). Analytics records definite selections.
type lookupDiagnostics struct {
	Diagnostics
	selectedForObservation bool
}

func (d *lookupDiagnostics) event(network, cause string) {
	if d != nil {
		d.Events = append(d.Events, DiagnosticEvent{Network: diagnosticSource(network), Public: network == publicSource, Cause: cause})
	}
}

func cloneDiagnostics(d lookupDiagnostics) lookupDiagnostics {
	d.Events = append([]DiagnosticEvent(nil), d.Events...)
	return d
}

// Resolver retains bounded answers and source choices for related questions.
type Resolver struct {
	profile    Profile
	options    ResolveOptions
	mu         sync.Mutex
	choices    map[string]sourceChoice
	cache      map[cacheKey]cacheEntry
	flights    map[string]*lookupFlight
	generation uint64
}
type sourceChoice struct {
	source  string
	expires time.Time
}
type cacheKey struct {
	name  string
	qtype uint16
}
type cacheEntry struct {
	result  Resolution
	expires time.Time
	source  string
}
type lookupFlight struct {
	done        chan struct{}
	cancel      context.CancelFunc
	waiters     int
	key         cacheKey
	generation  uint64
	result      Resolution
	diagnostics lookupDiagnostics
	err         error
}

const sourceLease = time.Second
const maxSourceChoices = 1024
const maxCacheEntries = 1024
const publicSource = "\x00public"

// NewResolver constructs an independent resolver. The profile and options must not be mutated while in use.
func NewResolver(p Profile, opts ResolveOptions) *Resolver {
	return &Resolver{profile: p, options: opts, choices: make(map[string]sourceChoice), cache: make(map[cacheKey]cacheEntry), flights: make(map[string]*lookupFlight)}
}

// Invalidate discards selections and answers after a network or power transition.
// The host must call it whenever interfaces, VPN state, sleep or wake change.
func (r *Resolver) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.invalidateLocked()
}

// Reload validates a complete profile before replacing it and invalidating prior state.
func (r *Resolver) Reload(input io.Reader) error {
	p, err := ParseProfile(input)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.profile = p
	r.invalidateLocked()
	return nil
}

func (r *Resolver) invalidateLocked() {
	r.generation++
	clear(r.choices)
	clear(r.cache)
	for _, f := range r.flights {
		f.cancel()
	}
	clear(r.flights)
}

func (r *Resolver) now() time.Time {
	if r.options.Clock != nil {
		return r.options.Clock()
	}
	return time.Now()
}
func cloneResolution(v Resolution) Resolution {
	v.Addresses = append([]netip.Addr(nil), v.Addresses...)
	return v
}

// Resolve keeps address families on the same selected source during its lease.
func (r *Resolver) Resolve(ctx context.Context, name string, qtype uint16) (Resolution, error) {
	return r.resolveWithDiagnostics(ctx, name, qtype, nil, observationReceipt{})
}

// ResolveWithDiagnostics returns an ephemeral explanation for this request. It does not retain a query history.
func (r *Resolver) ResolveWithDiagnostics(ctx context.Context, name string, qtype uint16) (Resolution, Diagnostics, error) {
	var d lookupDiagnostics
	result, err := r.resolveWithDiagnostics(ctx, name, qtype, &d, observationReceipt{})
	return result, d.Diagnostics, err
}

func (r *Resolver) resolveWithDiagnostics(ctx context.Context, name string, qtype uint16, out *lookupDiagnostics, receipt observationReceipt) (Resolution, error) {
	key := cacheKey{canonical(name), qtype}
	for {
		if err := ctx.Err(); err != nil {
			return Resolution{}, err
		}
		r.mu.Lock()
		now := r.now()
		if out != nil {
			*out = lookupDiagnostics{Diagnostics: Diagnostics{Rule: diagnosticRule(r.profile, name), Cache: "miss"}}
		}
		choice := r.choices[key.name]
		if !now.Before(choice.expires) {
			delete(r.choices, key.name)
			choice = sourceChoice{}
		}
		if entry, ok := r.cache[key]; ok {
			if now.Before(entry.expires) && choice.source == entry.source && choice.source != "" {
				value := cloneResolution(entry.result)
				if out != nil {
					out.Cache = "hit"
					out.selectedForObservation = true
					out.SelectedNetwork = diagnosticSource(choice.source)
					out.SelectedPublic = choice.source == publicSource
					out.LeaseRemaining = choice.expires.Sub(now)
					cause := "answer"
					if value.Rcode == dns.RcodeNameError {
						cause = "nxdomain"
					} else if len(value.Addresses) == 0 {
						cause = "nodata"
					}
					out.event(choice.source, cause)
				}
				remaining := entry.expires.Sub(now)
				if len(value.Addresses) > 0 {
					value.TTL = remaining
				} else {
					value.NegativeTTL = remaining
				}
				r.mu.Unlock()
				return value, nil
			}
			delete(r.cache, key)
		}
		if f := r.flights[key.name]; f != nil {
			f.waiters++
			if f.key == key && out != nil && receipt.observer != nil {
				out.Cache = "joined"
			}
			r.mu.Unlock()
			select {
			case <-f.done:
				r.mu.Lock()
				current := f.generation == r.generation
				result, err := cloneResolution(f.result), f.err
				if current && f.key == key && out != nil {
					*out = cloneDiagnostics(f.diagnostics)
					out.Cache = "joined"
				}
				r.mu.Unlock()
				if current && f.key == key {
					return result, err
				}
			case <-ctx.Done():
				r.mu.Lock()
				f.waiters--
				if f.waiters == 0 {
					f.cancel()
					if r.flights[key.name] == f {
						delete(r.flights, key.name)
					}
				}
				r.mu.Unlock()
				return Resolution{}, ctx.Err()
			}
			continue
		}
		call, cancel := context.WithCancel(context.Background())
		f := &lookupFlight{done: make(chan struct{}), cancel: cancel, waiters: 1, key: key, generation: r.generation}
		profile := r.profile
		r.flights[key.name] = f
		r.mu.Unlock()
		started := r.now()
		go func() {
			var source string
			limit := sourceLease
			d := lookupDiagnostics{Diagnostics: Diagnostics{Rule: diagnosticRule(profile, name), Cache: "miss"}}
			result, err := resolve(call, profile, name, qtype, r.options, choice.source, &source, &limit, &d, receipt)
			if err == nil && call.Err() == nil && choice.source != "" && !r.now().Before(choice.expires) {
				choice = sourceChoice{}
				source = ""
				limit = sourceLease
				started = r.now()
				d = lookupDiagnostics{Diagnostics: Diagnostics{Rule: diagnosticRule(profile, name), Cache: "miss"}}
				result, err = resolve(call, profile, name, qtype, r.options, "", &source, &limit, &d, receipt)
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			defer close(f.done)
			defer cancel()
			if r.flights[key.name] == f {
				delete(r.flights, key.name)
			}
			if f.generation != r.generation || err != nil || call.Err() != nil {
				f.result, f.err = cloneResolution(result), err
				f.diagnostics = d
				return
			}
			now := r.now()
			if elapsed := now.Sub(started); elapsed > 0 {
				limit -= elapsed
			}
			if choice.source == "" && source != "" && limit > 0 {
				if len(r.choices) >= maxSourceChoices {
					for k := range r.choices {
						delete(r.choices, k)
						break
					}
				}
				choice = sourceChoice{source: source, expires: now.Add(limit)}
				r.choices[key.name] = choice
			}
			ttl := result.NegativeTTL
			valid := result.HasNegativeTTL && (result.Rcode == dns.RcodeNameError || result.Rcode == dns.RcodeSuccess && len(result.Addresses) == 0)
			if result.Rcode == dns.RcodeSuccess && len(result.Addresses) > 0 {
				ttl = result.TTL
				valid = result.HasTTL
			}
			if remaining := choice.expires.Sub(now); ttl > remaining {
				ttl = remaining
			}
			if result.HasTTL && result.TTL > choice.expires.Sub(now) && source != "" {
				result.TTL = max(0, choice.expires.Sub(now))
			}
			if result.HasNegativeTTL && result.NegativeTTL > choice.expires.Sub(now) && source != "" {
				result.NegativeTTL = max(0, choice.expires.Sub(now))
			}
			if source != "" {
				d.SelectedNetwork = diagnosticSource(source)
				d.SelectedPublic = source == publicSource
			}
			if source != "" && source == choice.source {
				d.LeaseRemaining = max(0, choice.expires.Sub(now))
			}
			f.diagnostics = d
			f.result, f.err = cloneResolution(result), err
			if valid && ttl > 0 && source != "" && source == choice.source {
				if len(r.cache) >= maxCacheEntries {
					for k := range r.cache {
						delete(r.cache, k)
						break
					}
				}
				r.cache[key] = cacheEntry{cloneResolution(result), now.Add(ttl), source}
			}
		}()
		select {
		case <-f.done: // A zero-TTL or transient response must still be returned to its requester.
			// Results not admitted to cache are delivered by the flight.
			r.mu.Lock()
			result, err := cloneResolution(f.result), f.err
			current := f.generation == r.generation
			if current && out != nil {
				*out = cloneDiagnostics(f.diagnostics)
			}
			r.mu.Unlock()
			if !current {
				continue
			}
			return result, err
		case <-ctx.Done():
			r.mu.Lock()
			f.waiters--
			if f.waiters == 0 {
				f.cancel()
				if r.flights[key.name] == f {
					delete(r.flights, key.name)
				}
			}
			r.mu.Unlock()
			return Resolution{}, ctx.Err()
		}
	}
}

// Resolve selects one configured route and resolves an A or AAAA question.
func Resolve(ctx context.Context, p Profile, name string, qtype uint16, opts ResolveOptions) (Resolution, error) {
	return resolve(ctx, p, name, qtype, opts, "", nil, nil, nil, observationReceipt{})
}

func resolve(ctx context.Context, p Profile, name string, qtype uint16, opts ResolveOptions, selected string, source *string, limit *time.Duration, diag *lookupDiagnostics, receipt observationReceipt) (Resolution, error) {
	candidates, err := p.MatchRoute(name)
	if err != nil {
		return Resolution{}, err
	}
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		return Resolution{}, fmt.Errorf("unsupported question type")
	}
	name = canonical(name)
	if diag != nil {
		matched := false
		for _, route := range p.Routes {
			if _, ok := routeMatch(route.Domain, name); ok {
				matched = true
				if len(route.Via) == 0 {
					diag.event(publicSource, "empty_mapping")
				}
				break
			}
		}
		if !matched {
			diag.event(publicSource, "no_matching_rule")
		}
	}
	result := Resolution{Name: name, Rcode: dns.RcodeServerFailure}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	interfaces := opts.Interfaces
	if interfaces == nil {
		interfaces, err = candidateInterfaces()
		if err != nil {
			return result, err
		}
	}
	networkIndex := 0
	for _, c := range candidates {
		for networkIndex < len(p.Networks) && p.Networks[networkIndex].Name != c.Network {
			diag.event(p.Networks[networkIndex].Name, "not_mapped")
			networkIndex++
		}
		networkIndex++
		if selected != "" && selected != c.Network {
			diag.event(c.Network, "lease_skipped")
			continue
		}
		var n Network
		for _, x := range p.Networks {
			if x.Name == c.Network {
				n = x
				break
			}
		}
		addr, e := netip.ParseAddr(n.Resolver)
		if e != nil {
			return result, fmt.Errorf("network %q resolver must be a literal IP", n.Name)
		}
		endpoint := net.JoinHostPort(addr.String(), "53")
		if v := opts.NetworkEndpoints[n.Name]; v != "" {
			parsed, parseErr := netip.ParseAddrPort(v)
			if parseErr != nil || parsed.Port() == 0 || parsed.Addr().Zone() != "" || parsed.Addr().Unmap() != addr.Unmap() {
				return result, fmt.Errorf("network %q endpoint must use its resolver IP and a valid port", n.Name)
			}
			endpoint = v
		}
		eligible, e := identityInterfaces(n, addr, interfaces)
		if e != nil {
			diag.event(n.Name, "route_error")
			continue
		}
		if len(eligible) == 0 {
			diag.event(n.Name, "interface_unavailable")
		}
		attempt := receipt.attempts(n.Name)
		for _, iface := range eligible {
			query := dnsutil.SetQuestion(new(dns.Msg), c.Target+".", qtype)
			call, cancel := context.WithTimeout(ctx, timeout)
			reply, confirmed, e := exchangeNetworkObserved(call, n, endpoint, iface, query, attempt)
			callErr := call.Err()
			cancel()
			if !confirmed {
				cause := "identity_failure"
				if errors.Is(e, context.DeadlineExceeded) || errors.Is(callErr, context.DeadlineExceeded) {
					cause = "identity_timeout"
				}
				diag.event(n.Name, cause)
				if ctx.Err() != nil {
					return result, ctx.Err()
				}
				continue
			}
			if diag != nil {
				diag.selectedForObservation = true
				diag.SelectedNetwork = n.Name
				diag.SelectedPublic = false
			}
			if e != nil {
				cause := "upstream_error"
				var ne net.Error
				if errors.Is(e, context.DeadlineExceeded) || errors.Is(callErr, context.DeadlineExceeded) || errors.As(e, &ne) && ne.Timeout() {
					cause = "timeout"
				}
				diag.event(n.Name, cause)
				return result, nil
			}
			if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
				diag.event(n.Name, "upstream_failure")
				return result, nil
			}

			follow := func(target string) (*dns.Msg, error) {
				call, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				reply, err := adapter.ExchangeObserved(call, "udp", endpoint, iface, dnsutil.SetQuestion(new(dns.Msg), target+".", qtype), attempt)
				if err != nil {
					cause := "upstream_error"
					var ne net.Error
					if errors.Is(call.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
						cause = "timeout"
					}
					diag.event(n.Name, cause)
				}
				return reply, err
			}
			check := func(addr netip.Addr) error {
				if !AddressInNetwork(n, addr) {
					diag.event(n.Name, "range_violation")
					return fmt.Errorf("address outside network")
				}
				if e := VerifyEgress(addr, iface); e != nil {
					diag.event(n.Name, "route_error")
					return e
				}
				return nil
			}
			eventCount := 0
			if diag != nil {
				eventCount = len(diag.Events)
			}
			addresses, code, e := resolveAnswerChain(reply, qtype, follow, check, &result)
			if e != nil {
				if diag != nil && (len(diag.Events) == eventCount) {
					diag.event(n.Name, "invalid_response")
				}
				return result, nil
			}
			if code == dns.RcodeNameError {
				diag.event(n.Name, "nxdomain")
			} else if len(addresses) == 0 {
				diag.event(n.Name, "nodata")
			} else {
				diag.event(n.Name, "answer")
			}
			if code == dns.RcodeNameError && selected == "" {
				if limit != nil {
					if !result.HasNegativeTTL {
						*limit = 0
					} else if result.NegativeTTL < *limit {
						*limit = result.NegativeTTL
					}
				}
				result = Resolution{Name: name, Rcode: dns.RcodeServerFailure}
				break
			}
			result.Rcode = code
			if source != nil {
				*source = c.Network
			}
			result.Addresses = addresses
			return result, nil
		}
	}
	if diag != nil && diagnosticRule(p, name) != "" {
		for networkIndex < len(p.Networks) {
			diag.event(p.Networks[networkIndex].Name, "not_mapped")
			networkIndex++
		}
	}
	if selected != "" && selected != publicSource {
		return result, nil
	}
	if diag != nil {
		if selected == publicSource {
			diag.event(publicSource, "lease_selected")
		} else if len(candidates) > 0 {
			diag.event(publicSource, "fallback")
		}
		diag.selectedForObservation = false
		diag.SelectedNetwork = "public"
		diag.SelectedPublic = true
	}
	query := dnsutil.SetQuestion(new(dns.Msg), name+".", qtype)
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var reply *dns.Msg
	var follow func(string) (*dns.Msg, error)
	attempt := receipt.attempts(publicSource)
	if strings.HasPrefix(p.Resolver, "https://") {
		bootstrap := opts.PublicBootstrap
		if bootstrap == "" {
			u, _ := url.Parse(p.Resolver)
			ip, e := netip.ParseAddr(u.Hostname())
			if e != nil {
				return result, fmt.Errorf("public DoH bootstrap required")
			}
			port := u.Port()
			if port == "" {
				port = "443"
			}
			bootstrap = net.JoinHostPort(ip.String(), port)
		}
		d, e := adapter.NewDoH(p.Resolver, bootstrap, opts.Roots)
		if e != nil {
			return result, e
		}
		defer d.Close()
		if diag != nil {
			diag.selectedForObservation = true
		}
		follow = func(target string) (*dns.Msg, error) {
			return d.ExchangeObserved(call, dnsutil.SetQuestion(new(dns.Msg), target+".", qtype), attempt)
		}
		reply, err = d.ExchangeObserved(call, query, attempt)
	} else {
		ip, _ := netip.ParseAddr(p.Resolver)
		endpoint := net.JoinHostPort(ip.String(), "53")
		if opts.PublicEndpoint != "" {
			endpoint = opts.PublicEndpoint
			h, _, e := net.SplitHostPort(endpoint)
			if e != nil || net.ParseIP(h) == nil || !net.ParseIP(h).Equal(net.ParseIP(p.Resolver)) {
				return result, fmt.Errorf("public endpoint does not match resolver")
			}
		}
		iface := opts.PublicInterface
		if iface == "" {
			idx, e := routeInterface(ip)
			if e != nil {
				diag.event(publicSource, "route_error")
				return result, nil
			}
			i, e := net.InterfaceByIndex(idx)
			if e != nil {
				diag.event(publicSource, "route_error")
				return result, nil
			}
			iface = i.Name
		}
		if diag != nil {
			diag.selectedForObservation = true
		}
		follow = func(target string) (*dns.Msg, error) {
			return adapter.ExchangeObserved(call, "udp", endpoint, iface, dnsutil.SetQuestion(new(dns.Msg), target+".", qtype), attempt)
		}
		reply, err = adapter.ExchangeObserved(call, "udp", endpoint, iface, query, attempt)
	}
	if err != nil {
		cause := "upstream_error"
		var ne net.Error
		if errors.Is(call.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			cause = "timeout"
		}
		diag.event(publicSource, cause)
		return result, nil
	}
	if reply.Rcode != dns.RcodeNameError && reply.Rcode != dns.RcodeSuccess {
		diag.event(publicSource, "upstream_failure")
	}
	result.Rcode = reply.Rcode
	if source != nil && (reply.Rcode == dns.RcodeSuccess || reply.Rcode == dns.RcodeNameError) {
		*source = publicSource
	}
	if reply.Rcode == dns.RcodeSuccess || reply.Rcode == dns.RcodeNameError {
		eventCount := 0
		if diag != nil {
			eventCount = len(diag.Events)
		}
		originalFollow := follow
		follow = func(target string) (*dns.Msg, error) {
			response, e := originalFollow(target)
			if e != nil {
				cause := "upstream_error"
				var ne net.Error
				if errors.Is(call.Err(), context.DeadlineExceeded) || errors.Is(e, context.DeadlineExceeded) || errors.As(e, &ne) && ne.Timeout() {
					cause = "timeout"
				}
				diag.event(publicSource, cause)
			}
			return response, e
		}
		result.Addresses, result.Rcode, err = resolveAnswerChain(reply, qtype, follow, func(addr netip.Addr) error {
			if !publicAddress(addr) {
				diag.event(publicSource, "range_violation")
				return fmt.Errorf("non-public address")
			}
			return nil
		}, &result)
		if err != nil {
			if diag != nil && len(diag.Events) == eventCount {
				diag.event(publicSource, "invalid_response")
			}
			result.Rcode = dns.RcodeServerFailure
			result.Addresses = nil
			if source != nil {
				*source = ""
			}
		}
	}
	if err == nil && result.Rcode == dns.RcodeNameError {
		diag.event(publicSource, "nxdomain")
	} else if result.Rcode == dns.RcodeSuccess && err == nil {
		if len(result.Addresses) == 0 {
			diag.event(publicSource, "nodata")
		} else {
			diag.event(publicSource, "answer")
		}
	}
	return result, nil
}

// publicAddress excludes special-use ranges, including documentation and benchmarking ranges.
func publicAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || (addr.Is6() && !netip.MustParsePrefix("2000::/3").Contains(addr)) {
		return false
	}
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(cidr).Contains(addr) {
			return false
		}
	}
	return true
}

// resolveAnswerChain validates every answer and follows missing aliases at the same upstream.
func resolveAnswerChain(reply *dns.Msg, qtype uint16, follow func(string) (*dns.Msg, error), check func(netip.Addr) error, result *Resolution) ([]netip.Addr, uint16, error) {
	const maxAliases = 8
	if len(reply.Question) != 1 {
		return nil, 0, fmt.Errorf("invalid question")
	}
	current := canonical(reply.Question[0].Header().Name)
	seen := map[string]bool{current: true}
	aliases := 0
	var ttl uint32
	var hasTTL bool
	updateTTL := func(value uint32) {
		if !hasTTL || value < ttl {
			ttl = value
			hasTTL = true
		}
	}
	finish := func(addresses []netip.Addr, code uint16) ([]netip.Addr, uint16, error) {
		result.HasTTL = hasTTL
		if hasTTL {
			result.TTL = time.Duration(ttl) * time.Second
		}
		if code == dns.RcodeNameError || len(addresses) == 0 {
			soa := negativeSOA(reply, current)
			if soa != nil {
				negativeTTL := soa.Hdr.TTL
				if soa.Minttl < negativeTTL {
					negativeTTL = soa.Minttl
				}
				if hasTTL && ttl < negativeTTL {
					negativeTTL = ttl
				}
				result.HasNegativeTTL = true
				result.NegativeTTL = time.Duration(negativeTTL) * time.Second
			}
		}
		return addresses, code, nil
	}
	for {
		if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
			return nil, 0, fmt.Errorf("invalid alias response")
		}
		negative := reply.Rcode == dns.RcodeNameError
		records := make(map[string][]dns.RR)
		for _, rr := range reply.Answer {
			owner := rr.Header().Name
			if rr.Header().Class != dns.ClassINET || !validDomain(owner, false) {
				return nil, 0, fmt.Errorf("invalid answer owner")
			}
			records[canonical(owner)] = append(records[canonical(owner)], rr)
		}
		followed := false
		for {
			group := records[current]
			if len(group) == 0 {
				break
			}
			delete(records, current)
			var addresses []netip.Addr
			var target string
			for _, rr := range group {
				updateTTL(rr.Header().TTL)
				switch a := rr.(type) {
				case *dns.CNAME:
					if target != "" || len(group) != 1 || !strings.HasSuffix(a.Target, ".") || !validDomain(a.Target, false) {
						return nil, 0, fmt.Errorf("invalid alias")
					}
					target = canonical(a.Target)
				case *dns.A:
					if qtype != dns.TypeA {
						return nil, 0, fmt.Errorf("unexpected answer type")
					}
					addresses = append(addresses, a.A.Addr)
				case *dns.AAAA:
					if qtype != dns.TypeAAAA {
						return nil, 0, fmt.Errorf("unexpected answer type")
					}
					addresses = append(addresses, a.AAAA.Addr)
				default:
					return nil, 0, fmt.Errorf("unsupported answer")
				}
			}
			if target == "" {
				if negative {
					return nil, 0, fmt.Errorf("address in negative response")
				}
				if len(records) != 0 {
					return nil, 0, fmt.Errorf("unrelated answers")
				}
				for _, addr := range addresses {
					if err := check(addr); err != nil {
						return nil, 0, err
					}
				}
				return finish(addresses, dns.RcodeSuccess)
			}
			aliases++
			if aliases > maxAliases || seen[target] {
				return nil, 0, fmt.Errorf("alias loop or limit")
			}
			seen[target] = true
			current = target
			followed = true
		}
		if len(records) != 0 {
			return nil, 0, fmt.Errorf("unrelated answers")
		}
		if negative {
			return finish(nil, dns.RcodeNameError)
		}
		if !followed || negativeSOA(reply, current) != nil {
			return finish(nil, dns.RcodeSuccess)
		}
		var err error
		reply, err = follow(current)
		if err != nil {
			return nil, 0, err
		}
	}
}

// negativeSOA accepts one applicable SOA; ambiguous or unrelated authority is not cacheable.
func negativeSOA(reply *dns.Msg, name string) *dns.SOA {
	var soa *dns.SOA
	for _, rr := range reply.Ns {
		candidate, ok := rr.(*dns.SOA)
		if !ok || candidate.Hdr.Class != dns.ClassINET {
			continue
		}
		zone := canonical(candidate.Hdr.Name)
		if candidate.Hdr.Name != "." && (!validDomain(candidate.Hdr.Name, false) || (name != zone && !strings.HasSuffix(name, "."+zone))) {
			continue
		}
		if soa != nil {
			return nil
		}
		soa = candidate
	}
	return soa
}

// candidateInterfaces reads interface state without sending network traffic.
func candidateInterfaces() ([]string, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, i := range all {
		if i.Flags&net.FlagUp != 0 {
			names = append(names, i.Name)
		}
	}
	return names, nil
}

// DNS identity must only be sent on the interface selected for its resolver.
// Gateway identity remains scoped to each candidate because a VPN may change the default route.
func identityInterfaces(n Network, resolver netip.Addr, candidates []string) ([]string, error) {
	if n.Identity.DNSRecord == nil {
		return candidates, nil
	}
	index, err := routeInterface(resolver)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, err
	}
	for _, name := range candidates {
		if name == iface.Name {
			return []string{name}, nil
		}
	}
	return nil, nil
}
