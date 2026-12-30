package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSharedRequiresExplicitEnablement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	for _, input := range []string{"log_level: info\n", "authentication:\n  shared:\n    enabled: false\n"} {
		writeTestConfiguration(t, path, input)
		server, err := LoadServer(path)
		if err != nil {
			t.Fatal(err)
		}
		if value, generated, err := EnsureServerToken(&server); err != nil || generated || value != "" {
			t.Fatal("disabled Shared authentication generated a credential")
		}
	}
	writeTestConfiguration(t, path, "authentication:\n  shared:\n    enabled: true\n")
	server, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	token, generated, err := EnsureServerToken(&server)
	if err != nil || !generated || token == "" {
		t.Fatal("missing startup credential")
	}
	if current, generated, err := EnsureServerToken(&server); err != nil || generated || current != token {
		t.Fatal("credential changed on repeated initialization")
	}
	writeTestConfiguration(t, path, "authentication:\n  shared:\n    enabled: false\n    token: "+token+"\n")
	if _, err := LoadServer(path); err == nil || !strings.Contains(err.Error(), "authentication.shared.enabled") || strings.Contains(err.Error(), token) {
		t.Fatal("expected a safe error for a disabled credential")
	}
}

func TestPortListsAreCanonicalAndStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	const prefix = "forwards:\n  enabled: true\n  rules:\n    - cidr: 10.1.0.0/16\n      tcp: "
	for _, ports := range []string{"[]", "[0]", "[65536]", "[01]", "[0x10]", "[+1]", "[1.0]", "[\"22\"]", "[22, null]", "[true]", "[22-22]", "[80-22]", "[1-65536]", "[22-80, 80]", "[5432, 80]", "[22, 22]", "[\"22 - 23\"]", "[22, {start: 80, end: 80}]", "{port_ranges: []}"} {
		writeTestConfiguration(t, path, prefix+ports+"\n")
		if _, err := LoadServer(path); err == nil {
			t.Errorf("accepted malformed list %s", ports)
		}
	}
	writeTestConfiguration(t, path, prefix+"[1, \"80-443\", 65535]\n")
	server, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	want := PortList{{Start: 1, End: 1}, {Start: 80, End: 443}, {Start: 65535, End: 65535}}
	if !reflect.DeepEqual(server.Forwards.Rules[0].TCP, want) {
		t.Fatal("incorrect port intervals")
	}
}

func TestGroupedLimitsAndRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	const input = `
proxies:
  http:
    listeners:
      http:
        listen_address: ":8080"
    limits:
      max_concurrent_requests: 3
      max_backend_connections: 4
      max_upgrade_connections: 5
    timeouts:
      backend_idle_timeout: 12s
  udp:
    associations:
      max_total: 3
      max_per_proxy: 2
    pending_associations:
      max_total: 2
    new_associations_per_second:
      max_total: 1
    queue:
      max_bytes: 65536
forwards:
  enabled: true
  udp:
    max_datagram_bytes: 2048
    associations:
      max_total: 7
      max_per_forward: 5
      max_per_source_ip: 6
    pending_associations:
      max_total: 4
      max_per_forward: 3
    new_associations_per_second:
      max_total: 9
      max_per_forward: 8
  rules:
    - cidr: 10.2.0.0/16
      udp:
        - 53
        - "8000-8099"
virtual_network:
  enabled: true
  delivery_mode: loopback
  server_ports:
    tcp:
      - 22
`
	writeTestConfiguration(t, path, input)
	server, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	http := server.Proxies.HTTP.Limits
	if http.MaxConcurrentRequestsPerClient != 3 || http.MaxConcurrentRequestsPerDomain != 3 || http.MaxConcurrentHTTP2StreamsPerDomain != 3 || http.MaxIdleConnectionsPerDomain != 4 || http.MaxUpgradeConnectionsPerClient != 5 || http.MaxUpgradeConnectionsPerDomain != 5 {
		t.Fatalf("HTTP sub-limits: %+v", http)
	}
	udp := server.Proxies.UDP
	if udp.MaxAssociationsPerClient != 3 || udp.MaxAssociationsPerProxy != 2 || udp.MaxAssociationsPerSourceIP != 3 ||
		udp.MaxPendingAssociationsPerClient != 2 || udp.MaxPendingAssociationsPerProxy != 2 ||
		udp.MaxNewAssociationsPerSecondPerClient != 1 || udp.MaxNewAssociationsPerSecondPerProxy != 1 ||
		udp.MaxQueuedBytesPerAssociation != 65536 {
		t.Fatalf("UDP sub-limits: %+v", udp)
	}
	wire := ForwardUDPProtocolConfig(EffectiveForwardUDPConfig(server.Forwards))
	if wire.MaxAssociationsPerForward != 5 || wire.MaxAssociationsPerSourceIP != 6 ||
		wire.MaxPendingAssociationsPerForward != 3 || wire.MaxNewAssociationsPerSecondPerForward != 8 ||
		wire.MaxDatagramSize != 2048 || wire.MaxAssociationsPerClient != 7 {
		t.Fatalf("UDP Forward fields: %+v", wire)
	}
	data, err := yaml.Marshal(server)
	if err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, path, string(data))
	again, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		name          string
		before, after any
	}{
		{"proxies.http", server.Proxies.HTTP, again.Proxies.HTTP},
		{"proxies.udp", server.Proxies.UDP, again.Proxies.UDP},
		{"forwards", server.Forwards, again.Forwards},
		{"virtual_network", server.VirtualNetwork, again.VirtualNetwork},
	} {
		if !reflect.DeepEqual(check.before, check.after) {
			t.Errorf("%s changed after YAML round trip", check.name)
		}
	}
}

func TestRejectInvalidScopesAndLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	for _, input := range []string{
		"authentication:\n  shared_token: ''",
		"authentication:\n  managed_clients_path: ''",
		"security:\n  http_client_ip_header: ''",
		"virtual_network:\n  network_mode: tun",
		"proxies:\n  https:\n    listen_address: ':443'",
		"proxies:\n  http:\n    listen_address: ':80'",
		"proxies:\n  http:\n    limits:\n      max_idle_connections: 10",
		"proxies:\n  http:\n    limits:\n      max_concurrent_requests_per_domain: 3\n      max_concurrent_http2_streams_per_domain: 4",
		"proxies:\n  http:\n    limits:\n      max_backend_connections: 2\n      max_idle_connections_per_domain: 3",
		"proxies:\n  http:\n    limits:\n      max_concurrent_requests_per_client: 0",
		"proxies:\n  udp:\n    max_associations: 5",
		"proxies:\n  udp:\n    associations:\n      max_per_forward: 1",
		"forwards:\n  udp:\n    associations:\n      max_per_proxy: 1",
		"forwards:\n  udp:\n    pending_associations:\n      max_total: 3\n      max_per_forward: 4",
		"forwards:\n  udp:\n    new_associations_per_second:\n      max_per_forward: 0",
		"forwards:\n  udp:\n    queue:\n      max_bytes: 70000\n      max_bytes_per_association: 90000",
	} {
		writeTestConfiguration(t, path, input+"\n")
		if _, err := LoadServer(path); err == nil {
			t.Errorf("accepted invalid settings %s", input)
		}
	}
}

func TestGovernedLimitsFollowTotalOnlyWhenOmitted(t *testing.T) {
	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, "governed"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "server.yaml")
	writeTestConfiguration(t, path, "authentication:\n  governed_clients_dir: governed\n")
	record := filepath.Join(directory, "governed", "record.yaml")
	token, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	input := "authentication:\n  client_id: example\n  token: " + token + `
permissions:
  forwards:
    limits:
      max_total: 2
  proxies:
    tcp:
      - 22
    limits:
      max_total: 3
      max_tcp: 1
      max_links: 4
`
	writeTestConfiguration(t, record, input)
	server, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	permissions := server.GovernedClients["example"].Permissions
	if limits := permissions.Proxies.Limits; limits.MaxTCP != 1 || limits.MaxUDP != 3 || limits.MaxHTTP != 3 || limits.MaxLinks != 4 {
		t.Fatalf("unexpected proxy limits %+v", limits)
	}
	if limits := permissions.Forwards.Limits; limits.MaxTCP != 2 || limits.MaxUDP != 2 {
		t.Fatalf("unexpected forward limits %+v", limits)
	}
	for _, line := range []string{"max_http: 4", "max_udp: 0", "max_active_links: 3"} {
		writeTestConfiguration(t, record, input+"      "+line+"\n")
		if _, err := LoadServer(path); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
}

// Exercise the annotated examples too. The default full templates deliberately
// leave optional listeners, grants, mirror groups and declarations commented.
func TestAnnotatedTemplateExamples(t *testing.T) {
	t.Run("LF", func(t *testing.T) { testAnnotatedTemplates(t, "\n") })
	t.Run("CRLF", func(t *testing.T) { testAnnotatedTemplates(t, "\r\n") })
}

func testAnnotatedTemplates(t *testing.T, lineEnding string) {
	example := regexp.MustCompile(`(?m)^([ ]*)# ([ ]*(?:[a-z][a-z0-9_]*:|- )[^\n]*)$`)
	read := func(language, name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "config", language, name))
		if err != nil {
			t.Fatal(err)
		}
		// Exercise both checkout formats regardless of the local Git settings.
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		return example.ReplaceAllString(strings.ReplaceAll(text, "\n", lineEnding), "$1$2")
	}
	expanded := func(name string) (string, map[string]any) {
		t.Helper()
		en, zh := read("", name), read("zh", name)
		var english, chinese map[string]any
		if err := yaml.Unmarshal([]byte(en), &english); err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal([]byte(zh), &chinese); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(english, chinese) {
			t.Fatalf("different template fields or values in %s", name)
		}
		return en, english
	}
	random := func() string {
		t.Helper()
		token, err := GenerateToken()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	root := t.TempDir()
	for _, mode := range []string{"governed", "managed"} {
		if err := os.Mkdir(filepath.Join(root, mode), 0o700); err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(mode, mode+"-client.yaml")
		record, _ := expanded(name)
		writeTestConfiguration(t, filepath.Join(root, name), strings.ReplaceAll(record, "YOUR_"+strings.ToUpper(mode)+"_TOKEN", random()))
	}
	server, document := expanded("server.yaml")
	decoded := DefaultServer()
	if err := decodeYAML("server.yaml", []byte(server), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Proxies.Mirror.Governed) != 1 || len(decoded.Proxies.Mirror.Managed) != 1 {
		t.Fatal("missing mirror examples")
	}
	// Mirror members use separate identities. Exclude only that key from the
	// cross-file check, regardless of section order or checkout line endings.
	proxies, ok := document["proxies"].(map[string]any)
	if !ok {
		t.Fatal("expected a proxies mapping in the server template")
	}
	delete(proxies, "mirror")
	withoutMirrors, err := yaml.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "server.yaml")
	writeTestConfiguration(t, path, string(withoutMirrors))
	loaded, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.ManagedClients) != 1 || len(loaded.GovernedClients) != 1 || !loaded.VirtualNetwork.Enabled || !loaded.Forwards.Enabled {
		t.Fatal("server examples did not activate all records")
	}
	defaults := DefaultServer()
	if loaded.Proxies.HTTP.Timeouts != defaults.Proxies.HTTP.Timeouts {
		t.Errorf("template HTTP timeouts differ from defaults: %+v", loaded.Proxies.HTTP.Timeouts)
	}
	if loaded.Proxies.UDP != defaults.Proxies.UDP {
		t.Errorf("template UDP Proxy limits differ from defaults: %+v", loaded.Proxies.UDP)
	}
	if loaded.Forwards.UDP != defaults.Forwards.UDP {
		t.Errorf("template UDP Forward limits differ from defaults: %+v", loaded.Forwards.UDP)
	}
	clientPath := filepath.Join(root, "client.yaml")
	clientTemplate, _ := expanded("client.yaml")
	writeTestConfiguration(t, clientPath, strings.ReplaceAll(clientTemplate, "PORTWAY_TOKEN_REQUIRED", random()))
	client, err := LoadClient(clientPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(client.Proxies) != 3 || len(client.Forwards) != 1 {
		t.Fatal("incomplete client examples")
	}
}
