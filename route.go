package namely

import (
	"fmt"
	"strings"
)

// Candidate identifies a network and its rewritten DNS target.
type Candidate struct {
	Network string
	Target  string
}

// MatchRoute selects the first matching rule and returns candidates in network order.
// An empty result directs the caller to public DNS.
func (p Profile) MatchRoute(name string) ([]Candidate, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if !validDomain(name, false) {
		return nil, fmt.Errorf("invalid query name %q", name)
	}
	name = canonical(name)
	for _, r := range p.Routes {
		label, match := routeMatch(r.Domain, name)
		if !match {
			continue
		}
		var result []Candidate
		for _, n := range p.Networks {
			if target, ok := r.Via[n.Name]; ok {
				target = canonical(target)
				if strings.HasPrefix(target, "*.") {
					target = label + target[1:]
				}
				result = append(result, Candidate{n.Name, target})
			}
		}
		return result, nil
	}
	return nil, nil
}
func canonical(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
func routeMatch(pattern, name string) (string, bool) {
	pattern = canonical(pattern)
	name = canonical(name)
	if !strings.HasPrefix(pattern, "*.") {
		return "", pattern == name
	}
	suffix := pattern[1:]
	if !strings.HasSuffix(name, suffix) {
		return "", false
	}
	label := strings.TrimSuffix(name, suffix)
	return label, label != "" && !strings.Contains(label, ".")
}

// ShadowedRoutes returns indexes of rules entirely covered by an earlier rule.
func (p Profile) ShadowedRoutes() []int {
	var result []int
	for i, r := range p.Routes {
		for _, earlier := range p.Routes[:i] {
			a, b := canonical(earlier.Domain), canonical(r.Domain)
			covered := a == b
			if !strings.HasPrefix(b, "*.") {
				_, covered = routeMatch(a, b)
			}
			if covered {
				result = append(result, i)
				break
			}
		}
	}
	return result
}
