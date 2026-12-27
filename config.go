package namely

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Profile is a versioned, ordered DNS configuration.
type Profile struct {
	Version  int       `yaml:"version"`
	Resolver string    `yaml:"resolver"`
	Networks []Network `yaml:"networks"`
	Routes   []Route   `yaml:"routes"`
}
type Network struct {
	Name     string   `yaml:"name"`
	Resolver string   `yaml:"resolver"`
	Identity Identity `yaml:"identity"`
	CIDRs    []string `yaml:"cidrs"`
}
type Identity struct {
	GatewayMAC string     `yaml:"gateway_mac"`
	DNSRecord  *DNSRecord `yaml:"dns_record"`
}
type DNSRecord struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}
type Route struct {
	Domain string            `yaml:"domain"`
	Via    map[string]string `yaml:"via"`
}

// ParseProfile decodes and validates one complete configuration before use.
func ParseProfile(r io.Reader) (Profile, error) {
	var p Profile
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	if err := d.Decode(&p); err != nil {
		return Profile{}, fmt.Errorf("decode profile (obsolete zones and sources are unsupported): %w", err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		if err == nil {
			return Profile{}, fmt.Errorf("profile must contain one YAML document")
		}
		return Profile{}, fmt.Errorf("decode profile: %w", err)
	}
	if err := p.validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}
func (p Profile) validate() error {
	if p.Version != 1 {
		return fmt.Errorf("unsupported profile version %d", p.Version)
	}
	if !validResolver(p.Resolver) {
		return fmt.Errorf("invalid public resolver %q", p.Resolver)
	}
	names := map[string]bool{}
	for _, n := range p.Networks {
		if n.Name == "" || strings.TrimSpace(n.Name) != n.Name || names[n.Name] {
			return fmt.Errorf("empty or duplicate network name %q", n.Name)
		}
		names[n.Name] = true
		if !validResolver(n.Resolver) {
			return fmt.Errorf("network %q: invalid resolver %q", n.Name, n.Resolver)
		}
		if (n.Identity.GatewayMAC == "") == (n.Identity.DNSRecord == nil) {
			return fmt.Errorf("network %q: specify exactly one identity method", n.Name)
		}
		if n.Identity.GatewayMAC != "" {
			m, err := net.ParseMAC(n.Identity.GatewayMAC)
			if err != nil || len(m) != 6 {
				return fmt.Errorf("network %q: invalid gateway_mac", n.Name)
			}
		}
		if id := n.Identity.DNSRecord; id != nil {
			if !validDomain(id.Name, false) {
				return fmt.Errorf("network %q: invalid identity name", n.Name)
			}
			if _, err := netip.ParseAddr(id.Value); err != nil {
				return fmt.Errorf("network %q: invalid identity value", n.Name)
			}
		}
		if len(n.CIDRs) == 0 {
			return fmt.Errorf("network %q: at least one CIDR required", n.Name)
		}
		for _, c := range n.CIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				return fmt.Errorf("network %q: invalid CIDR %q", n.Name, c)
			}
		}
	}
	for _, r := range p.Routes {
		if !validDomain(r.Domain, true) {
			return fmt.Errorf("invalid route domain %q", r.Domain)
		}
		if r.Via == nil {
			return fmt.Errorf("route %q: via must be an explicit mapping", r.Domain)
		}
		for name, target := range r.Via {
			if !names[name] {
				return fmt.Errorf("route %q: unknown network %q", r.Domain, name)
			}
			if !validDomain(target, true) || (strings.HasPrefix(target, "*.") && !strings.HasPrefix(r.Domain, "*.")) {
				return fmt.Errorf("route %q: invalid or unbound rewrite %q", r.Domain, target)
			}
			if strings.HasPrefix(target, "*.") {
				sourceSuffix := strings.TrimSuffix(r.Domain, ".")[1:]
				targetSuffix := strings.TrimSuffix(target, ".")[1:]
				maxCapture := 253 - len(sourceSuffix)
				if maxCapture > 63 {
					maxCapture = 63
				}
				if maxCapture < 1 || maxCapture+len(targetSuffix) > 253 {
					return fmt.Errorf("route %q: rewrite %q can exceed DNS name length", r.Domain, target)
				}
			}
		}
	}
	return nil
}
func validResolver(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return false
	}
	if _, err := netip.ParseAddr(u.Hostname()); err != nil && !validDomain(u.Hostname(), false) {
		return false
	}
	if u.Port() != "" {
		port, err := net.LookupPort("tcp", u.Port())
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}
func validDomain(s string, wildcard bool) bool {
	s = strings.TrimSuffix(s, ".")
	if wildcard && strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ConfigStore atomically replaces a validated profile. Returned profiles are independent copies.
type ConfigStore struct {
	mu      sync.RWMutex
	profile *Profile
}

func (s *ConfigStore) Reload(r io.Reader) error {
	p, err := ParseProfile(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profile = &p
	return nil
}
func (s *ConfigStore) Current() (Profile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.profile == nil {
		return Profile{}, false
	}
	p := *s.profile
	p.Networks = append([]Network(nil), p.Networks...)
	for i := range p.Networks {
		p.Networks[i].CIDRs = append([]string(nil), p.Networks[i].CIDRs...)
		if p.Networks[i].Identity.DNSRecord != nil {
			d := *p.Networks[i].Identity.DNSRecord
			p.Networks[i].Identity.DNSRecord = &d
		}
	}
	p.Routes = append([]Route(nil), p.Routes...)
	for i := range p.Routes {
		m := make(map[string]string, len(p.Routes[i].Via))
		for k, v := range p.Routes[i].Via {
			m[k] = v
		}
		p.Routes[i].Via = m
	}
	return p, true
}
