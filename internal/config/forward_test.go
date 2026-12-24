package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/acexy/portway/internal/protocol"
)

func TestLoadServerForwardUDPOverridesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	writeTestConfiguration(t, path, `
forwards:
  enabled: true
  udp:
    association_idle_timeout: 30s
  rules:
    - ip_range: 127.0.0.1/32
      udp:
        port_ranges:
          - start: 53
            end: 53
`)
	configuration, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	if configuration.Forwards.UDP.AssociationIdleTimeout != 30*time.Second ||
		configuration.Forwards.UDP.MaxDatagramSize != DefaultUDPConfig().MaxDatagramSize {
		t.Fatalf("unexpected Forward UDP configuration: %+v", configuration.Forwards.UDP)
	}
}

func TestForwardRulesRequireStrictFieldsAndNonemptyProtocols(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	for _, extra := range []string{
		"  enabld: true", "  udp:\n    max_datagram_szie: 1234",
		"      tcpx: true", "      tcp: {}", "      tcp:\n        port_ranges: []",
	} {
		writeTestConfiguration(t, path, `forwards:
  rules:
    - ip_range: 127.0.0.1/32
      udp:
        port_ranges:
          - start: 53
            end: 53
`+extra+"\n")
		if _, err := LoadServer(path); err == nil {
			t.Fatalf("accepted invalid field %q", extra)
		}
	}
}

func testForwardRule(cidr string, forwardType protocol.ForwardType, start uint16, end uint16) ForwardIPRule {
	rule := ForwardIPRule{IPRange: cidr}
	portRange := []PortRange{{Start: start, End: end}}
	if forwardType == protocol.ForwardTypeTCP {
		rule.TCP.PortRanges = portRange
	} else {
		rule.UDP.PortRanges = portRange
	}
	return rule
}

func TestValidateClientForwardConfiguration(t *testing.T) {
	configuration := DefaultClient()
	configuration.Authentication.Token = "client-forward-token-with-more-than-thirty-two-characters"
	configuration.Forwards = []ForwardConfig{{
		Name:   "database",
		Type:   protocol.ForwardTypeTCP,
		Listen: EndpointConfig{IP: "127.0.0.1", Port: 15432},
		Target: EndpointConfig{IP: "10.20.1.15", Port: 5432},
	}}
	if err := validateClient(configuration); err != nil {
		t.Fatalf("validate client Forward: %v", err)
	}

	configuration.Proxies = []ProxyConfig{{
		Name: "database", Type: protocol.ProxyTypeTCP,
		Local:  EndpointConfig{IP: "127.0.0.1", Port: 22},
		Public: ProxyPublicConfig{Port: 22022},
	}}
	if err := validateClient(configuration); err == nil ||
		!strings.Contains(err.Error(), "duplicates a proxy name") {
		t.Fatalf("expected shared name rejection, got %v", err)
	}
}

func TestValidateForwardServerRules(t *testing.T) {
	rules := []ForwardIPRule{
		testForwardRule("10.0.0.0/8", protocol.ForwardTypeTCP, 5000, 5999),
	}
	if err := validateForwardServerConfig(ForwardServerConfig{Rules: rules}); err != nil {
		t.Fatalf("disabled Forward must allow validated preconfigured rules: %v", err)
	}
	if err := validateForwardServerConfig(ForwardServerConfig{Enabled: true}); err == nil {
		t.Fatal("enabled Forward without rules was accepted")
	}
	overlapping := append([]ForwardIPRule(nil), rules...)
	overlapping = append(
		overlapping,
		testForwardRule("10.20.0.0/16", protocol.ForwardTypeTCP, 5432, 5432),
	)
	if err := validateForwardServerConfig(ForwardServerConfig{
		Enabled: true,
		Rules:   overlapping,
	}); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("expected overlapping CIDR rejection, got %v", err)
	}
}

func TestForwardRulesRequireConcreteUnicastTargets(t *testing.T) {
	rules := []ForwardIPRule{
		testForwardRule("::/0", protocol.ForwardTypeUDP, 53, 53),
		testForwardRule("0.0.0.0/0", protocol.ForwardTypeUDP, 53, 53),
	}
	if err := validateForwardRules("rules", rules); err != nil {
		t.Fatal(err)
	}
	index := IndexForwardRules(rules)
	for _, ip := range []string{"0.0.0.0", "::", "::ffff:127.0.0.1", "ff02::1", "224.0.0.1", "255.255.255.255", "fe80::1%en0"} {
		if _, allowed := index.Match(protocol.ForwardTypeUDP, ip, 53); allowed {
			t.Errorf("broad rule admitted %s", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.1.1", "fe80::1", "192.0.2.1", "2001:db8::1"} {
		if _, allowed := index.Match(protocol.ForwardTypeUDP, ip, 53); !allowed {
			t.Errorf("explicitly allowed unicast target %s rejected", ip)
		}
	}
	for _, cidr := range []string{"0.0.0.0/32", "::/128", "::ffff:0.0.0.0/96", "224.0.0.0/4", "ff00::/8", "255.255.255.255/32"} {
		rule := testForwardRule(cidr, protocol.ForwardTypeUDP, 53, 53)
		if err := validateForwardRules("rules", []ForwardIPRule{rule}); err == nil {
			t.Errorf("accepted rule with no valid target %s", cidr)
		}
	}
}

func TestLoadServerRequiresRulesWhenDisabledForwardSectionIsPresent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	writeTestConfiguration(t, path, "forwards:\n  enabled: false\n")
	if _, err := LoadServer(path); err == nil || !strings.Contains(err.Error(), "forwards.rules") {
		t.Fatalf("disabled configured Forward without rules was accepted: %v", err)
	}
}

func TestLoadServerValidatesForwardRulesAcrossAuthenticationModes(t *testing.T) {
	directory := t.TempDir()
	governedDirectory := filepath.Join(directory, "governed")
	managedDirectory := filepath.Join(directory, "managed")
	if err := os.Mkdir(governedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, filepath.Join(governedDirectory, "client.yaml"), `
authentication:
  client_id: governed-client
  token: governed-forward-token-with-more-than-thirty-two-characters
permissions:
  forwards:
    rules:
      - ip_range: 10.20.0.0/16
        tcp:
          port_ranges:
            - start: 5432
              end: 5432
`)
	writeTestConfiguration(t, filepath.Join(managedDirectory, "client.yaml"), `
authentication:
  client_id: managed-client
  token: managed-forward-token-with-more-than-thirty-two-characters
permissions:
  forwards:
    rules:
      - ip_range: 10.30.0.0/16
        udp:
          port_ranges:
            - start: 53
              end: 53
configuration:
  revision: 1
  proxies: []
  forwards:
    - name: dns
      type: udp
      listen:
        ip: 127.0.0.1
        port: 1053
      target:
        ip: 10.30.0.53
        port: 53
`)
	serverPath := filepath.Join(directory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
forwards:
  enabled: true
  rules:
    - ip_range: 10.0.0.0/8
      tcp:
        port_ranges:
          - start: 5000
            end: 5999
      udp:
        port_ranges:
          - start: 53
            end: 53
authentication:
  governed_clients_path: governed
  managed_clients_path: managed
`)
	configuration, err := LoadServer(serverPath)
	if err != nil {
		t.Fatalf("load valid Forward configuration: %v", err)
	}
	if !configuration.Forwards.Enabled || len(configuration.ManagedClients["managed-client"].Configuration.Forwards) != 1 {
		t.Fatal("Forward configuration was not loaded")
	}
}

func TestLoadServerRejectsForwardPermissionOutsideGlobalRule(t *testing.T) {
	directory := t.TempDir()
	governedDirectory := filepath.Join(directory, "governed")
	if err := os.Mkdir(governedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, filepath.Join(governedDirectory, "client.yaml"), `
authentication:
  client_id: governed-client
  token: governed-forward-token-with-more-than-thirty-two-characters
permissions:
  forwards:
    rules:
      - ip_range: 10.20.0.0/16
        tcp:
          port_ranges:
            - start: 4900
              end: 5100
`)
	serverPath := filepath.Join(directory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
forwards:
  enabled: true
  rules:
    - ip_range: 10.0.0.0/8
      tcp:
        port_ranges:
          - start: 5000
            end: 5999
authentication:
  governed_clients_path: governed
`)
	if _, err := LoadServer(serverPath); err == nil ||
		!strings.Contains(err.Error(), "not a subset") {
		t.Fatalf("expected Forward subset rejection, got %v", err)
	}
}

func TestLoadServerRejectsManagedForwardOutsideEffectiveRule(t *testing.T) {
	directory := t.TempDir()
	managedDirectory := filepath.Join(directory, "managed")
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, filepath.Join(managedDirectory, "client.yaml"), `
authentication:
  client_id: managed-client
  token: managed-forward-token-with-more-than-thirty-two-characters
configuration:
  revision: 1
  proxies: []
  forwards:
    - name: database
      type: tcp
      listen:
        ip: 127.0.0.1
        port: 15432
      target:
        ip: 10.20.1.15
        port: 5432
`)
	serverPath := filepath.Join(directory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
forwards:
  enabled: true
  rules:
    - ip_range: 10.0.0.0/8
      tcp:
        port_ranges:
          - start: 22
            end: 22
authentication:
  managed_clients_path: managed
`)
	if _, err := LoadServer(serverPath); err == nil ||
		!strings.Contains(err.Error(), "target is not allowed") {
		t.Fatalf("expected Managed Forward target rejection, got %v", err)
	}
}

func TestDisabledForwardKeepsGovernedAndManagedConfigurationDormant(t *testing.T) {
	configuration := DefaultServer()
	configuration.Forwards = ForwardServerConfig{
		Configured: true,
		Enabled:    false,
		Rules: []ForwardIPRule{{
			IPRange: "127.0.0.1/32",
			TCP:     ForwardPortPermission{PortRanges: []PortRange{{Start: 5432, End: 5432}}},
		}},
	}
	configuration.GovernedClients = map[string]GovernedClientConfig{
		"governed": {
			Authentication: ClientAuthenticationConfig{ClientID: "governed", Token: "governed-token-with-more-than-thirty-two-characters"},
			Permissions: GovernedPermissions{
				Proxies: GovernedProxyPermissions{Limits: DefaultProxyPermissionLimits()},
				Forwards: GovernedForwardPermissions{
					Rules: configuration.Forwards.Rules, Limits: DefaultForwardPermissionLimits(),
				},
			},
		},
	}
	configuration.ManagedClients = map[string]ManagedClientConfig{
		"managed": {
			Authentication: ClientAuthenticationConfig{ClientID: "managed", Token: "managed-token-with-more-than-thirty-two-characters"},
			Configuration: ManagedConfiguration{Revision: 1, Forwards: []ForwardConfig{{
				Name: "database", Type: protocol.ForwardTypeTCP,
				Listen: EndpointConfig{IP: "127.0.0.1", Port: 15432},
				Target: EndpointConfig{IP: "127.0.0.1", Port: 5432},
			}}},
		},
	}
	if err := validateForwardConfiguration(configuration); err != nil {
		t.Fatalf("disabled Forward rejected dormant client configuration: %v", err)
	}
}

func TestForwardRuleIndexBoundaries(t *testing.T) {
	rules := []ForwardIPRule{
		testForwardRule("2001:db8::/32", protocol.ForwardTypeUDP, 1, 65535),
		testForwardRule("10.1.0.0/16", protocol.ForwardTypeTCP, 22, 23),
		testForwardRule("10.0.0.0/16", protocol.ForwardTypeTCP, 80, 80),
	}
	rules[1].TCP.PortRanges = append(rules[1].TCP.PortRanges, PortRange{Start: 443, End: 444})
	index := IndexForwardRules(rules)
	for _, tt := range []struct {
		ip      string
		port    uint16
		kind    protocol.ForwardType
		allowed bool
	}{
		{"10.0.255.255", 80, protocol.ForwardTypeTCP, true},
		{"10.1.0.0", 22, protocol.ForwardTypeTCP, true},
		{"10.1.0.1", 80, protocol.ForwardTypeTCP, false},
		{"10.1.0.1", 444, protocol.ForwardTypeTCP, true},
		{"10.2.0.0", 443, protocol.ForwardTypeTCP, false},
		{"2001:db8::1", 65535, protocol.ForwardTypeUDP, true},
		{"2001:db8::1", 65535, protocol.ForwardTypeTCP, false},
	} {
		if _, ok := index.Match(tt.kind, tt.ip, tt.port); ok != tt.allowed {
			t.Fatalf("unexpected authorization: %+v", tt)
		}
	}
	if rules[0].IPRange != "2001:db8::/32" {
		t.Fatal("index changed source order")
	}
}

func BenchmarkForwardRuleIndex(b *testing.B) {
	for _, count := range []int{1, 128, 1024} {
		rules := make([]ForwardIPRule, count)
		for i := range rules {
			rules[i] = testForwardRule(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), protocol.ForwardTypeTCP, 1, 65535)
		}
		index := IndexForwardRules(rules)
		target := fmt.Sprintf("10.%d.%d.1", (count-1)/256, (count-1)%256)
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := index.Match(protocol.ForwardTypeTCP, target, 443); !ok {
					b.Fatal("target missing")
				}
			}
		})
	}
}
