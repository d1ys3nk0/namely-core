package namely

import (
	"strings"
	"testing"
)

const validProfile = `version: 1
resolver: https://1.1.1.1/dns-query
networks:
  - name: lan
    resolver: 192.0.2.1
    identity:
      gateway_mac: "02:00:00:00:00:01"
    cidrs: [192.0.2.0/24]
  - name: tunnel
    resolver: 198.51.100.1
    identity:
      dns_record:
        name: control.example.test
        value: 198.51.100.2
    cidrs: [198.51.100.0/24]
routes:
  - domain: bypass.example.test
    via: {}
  - domain: "*.example.test"
    via:
      lan: "*.lan.example.test"
      tunnel: "*.tunnel.example.test"
`

func TestProfileReloadPreservesPriorConfiguration(t *testing.T) {
	var store ConfigStore
	if err := store.Reload(strings.NewReader(validProfile)); err != nil {
		t.Fatal(err)
	}
	before, ok := store.Current()
	if !ok || len(before.Networks) != 2 || before.Networks[0].Name != "lan" || len(before.Routes) != 2 || before.Routes[0].Via == nil {
		t.Fatalf("unexpected profile: %#v", before)
	}
	if err := store.Reload(strings.NewReader("version: 2\n")); err == nil {
		t.Fatal("invalid reload accepted")
	}
	after, ok := store.Current()
	if !ok || after.Networks[0].Name != "lan" || len(after.Routes) != 2 {
		t.Fatalf("prior profile lost: %#v", after)
	}
}

func TestProfileValidation(t *testing.T) {
	cases := map[string]string{
		"obsolete zones":       validProfile + "zones: []\n",
		"obsolete sources":     validProfile + "sources: []\n",
		"duplicate network":    strings.Replace(validProfile, "name: tunnel", "name: lan", 1),
		"duplicate via":        strings.Replace(validProfile, "      tunnel: \"*.tunnel.example.test\"", "      lan: \"*.tunnel.example.test\"", 1),
		"unknown network":      strings.Replace(validProfile, "      tunnel: ", "      unknown: ", 1),
		"bad resolver":         strings.Replace(validProfile, "https://1.1.1.1/dns-query", "http://example.test", 1),
		"bad CIDR":             strings.Replace(validProfile, "192.0.2.0/24", "192.0.2.0/99", 1),
		"conflicting identity": strings.Replace(validProfile, "      gateway_mac:", "      dns_record: {name: control.example.test, value: 192.0.2.2}\n      gateway_mac:", 1),
		"unbound wildcard":     strings.Replace(validProfile, "bypass.example.test\n    via: {}", "bypass.example.test\n    via: {lan: '*.lan.example.test'}", 1),
		"missing via":          strings.Replace(validProfile, "    via: {}\n", "", 1),
		"second document":      validProfile + "---\nversion: 1\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseProfile(strings.NewReader(input)); err == nil {
				t.Fatal("invalid profile accepted")
			}
		})
	}
}

func TestCurrentReturnsIndependentCopy(t *testing.T) {
	var store ConfigStore
	if err := store.Reload(strings.NewReader(validProfile)); err != nil {
		t.Fatal(err)
	}
	first, _ := store.Current()
	first.Networks[0].CIDRs[0] = "changed"
	first.Networks[1].Identity.DNSRecord.Value = "changed"
	first.Routes[1].Via["lan"] = "changed"
	second, _ := store.Current()
	if second.Networks[0].CIDRs[0] == "changed" || second.Networks[1].Identity.DNSRecord.Value == "changed" || second.Routes[1].Via["lan"] == "changed" {
		t.Fatal("caller modified active configuration")
	}
}

func TestReloadRejectsZeroResolverPortAndPreservesProfile(t *testing.T) {
	var store ConfigStore
	if err := store.Reload(strings.NewReader(validProfile)); err != nil {
		t.Fatal(err)
	}
	invalid := strings.Replace(validProfile, "https://1.1.1.1/dns-query", "https://1.1.1.1:0/dns-query", 1)
	if err := store.Reload(strings.NewReader(invalid)); err == nil {
		t.Fatal("zero-port resolver accepted")
	}
	current, ok := store.Current()
	if !ok || current.Resolver != "https://1.1.1.1/dns-query" {
		t.Fatalf("prior profile lost: %#v", current)
	}
}
