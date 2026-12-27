package namely

import (
	"reflect"
	"strings"
	"testing"
)

func TestRouteFirstMatchAndExpansion(t *testing.T) {
	p := Profile{Version: 1, Resolver: "192.0.2.1", Networks: []Network{{Name: "a", Resolver: "192.0.2.1", Identity: Identity{GatewayMAC: "02:00:00:00:00:01"}, CIDRs: []string{"192.0.2.0/24"}}, {Name: "b", Resolver: "192.0.2.2", Identity: Identity{GatewayMAC: "02:00:00:00:00:02"}, CIDRs: []string{"192.0.2.0/24"}}}, Routes: []Route{{Domain: "*.example.test", Via: map[string]string{"b": "fixed.test", "a": "*.internal.test"}}, {Domain: "host.example.test", Via: map[string]string{}}}}
	got, err := p.MatchRoute("HOST.Example.Test.")
	if err != nil || len(got) != 2 || got[0].Target != "host.internal.test" || got[1].Target != "fixed.test" {
		t.Fatalf("%+v %v", got, err)
	}
	p.Routes[0], p.Routes[1] = p.Routes[1], p.Routes[0]
	got, err = p.MatchRoute("host.example.test")
	if err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRouteBoundariesAndDiagnostics(t *testing.T) {
	p, err := ParseProfile(strings.NewReader(validProfile))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"example.test", "deep.host.example.test", "unmatched.test", "bypass.example.test"} {
		got, err := p.MatchRoute(name)
		if err != nil || len(got) != 0 {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	if _, err = p.MatchRoute("bad..example.test"); err == nil {
		t.Fatal("malformed name accepted")
	}
	p.Routes = append(p.Routes, Route{Domain: "host.example.test", Via: map[string]string{}}, Route{Domain: "*.example.test", Via: map[string]string{}})
	if got := p.ShadowedRoutes(); !reflect.DeepEqual(got, []int{2, 3}) {
		t.Fatalf("shadowed: %v", got)
	}
	p.Networks[0], p.Networks[1] = p.Networks[1], p.Networks[0]
	got, err := p.MatchRoute("host.example.test")
	if err != nil || len(got) != 2 || got[0].Network != "tunnel" || got[1].Network != "lan" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRejectsOversizedExpandedTarget(t *testing.T) {
	p, err := ParseProfile(strings.NewReader(validProfile))
	if err != nil {
		t.Fatal(err)
	}
	suffix := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63)
	p.Routes[1].Via["lan"] = "*." + suffix
	if err := p.validate(); err == nil {
		t.Fatal("oversized expansion accepted")
	}
}

func TestViaOrderAndGeneratedTargetAreNotRecursive(t *testing.T) {
	p, err := ParseProfile(strings.NewReader(validProfile))
	if err != nil {
		t.Fatal(err)
	}
	p.Routes = append([]Route{{Domain: "*.lan.example.test", Via: map[string]string{}}}, p.Routes...)
	first, err := p.MatchRoute("host.example.test")
	if err != nil {
		t.Fatal(err)
	}
	p.Routes[2].Via = map[string]string{"tunnel": "*.tunnel.example.test", "lan": "*.lan.example.test"}
	second, err := p.MatchRoute("host.example.test")
	if err != nil || !reflect.DeepEqual(first, second) || len(second) != 2 || second[0].Target != "host.lan.example.test" {
		t.Fatalf("%+v %+v %v", first, second, err)
	}
}
