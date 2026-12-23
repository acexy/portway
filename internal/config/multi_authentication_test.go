package config

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
)

func TestLoadServerBuildsMultiModeAuthenticationSnapshot(t *testing.T) {
	configurationDirectory := t.TempDir()
	governedDirectory := filepath.Join(configurationDirectory, "governed")
	managedDirectory := filepath.Join(configurationDirectory, "managed")
	if err := os.Mkdir(governedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, filepath.Join(governedDirectory, "customer-a.yaml"), `
authentication:
  client_id: customer-a
  token: cG9ydHdheS10ZXN0LWdvdmVybmVkLXRva2VuLTAwMDE
permissions:
  proxies:
    tcp:
      port_ranges:
        - start: 20000
          end: 20999
    http:
      public_schemes: [http]
      domains:
        - "*.customer-a.example.com"
`)
	writeTestConfiguration(t, filepath.Join(managedDirectory, "internal-a.yaml"), `
authentication:
  client_id: internal-a
  token: cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE
configuration:
  revision: 1
  proxies:
    - name: ssh
      type: tcp
      local:
        ip: 127.0.0.1
        port: 22
      public:
        port: 22022
`)
	serverPath := filepath.Join(configurationDirectory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
proxies:
  http:
    listen_address: 127.0.0.1:8080
authentication:
  shared_token: cG9ydHdheS10ZXN0LXNoYXJlZC10b2tlbi0wMDAwMDE
  governed_clients_path: governed
  managed_clients_path: managed
`)

	configuration, err := LoadServer(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := BuildAuthenticationSnapshot(configuration)
	if err != nil {
		t.Fatal(err)
	}
	governedSelector := authentication.Selector(
		"cG9ydHdheS10ZXN0LWdvdmVybmVkLXRva2VuLTAwMDE",
	)
	record, exists := snapshot.Resolve(governedSelector[:])
	if !exists {
		t.Fatal("governed authentication record was not indexed")
	}
	if record.Context.Mode != authentication.ModeGoverned ||
		record.Context.ClientID != "customer-a" {
		t.Fatalf("unexpected governed authentication context: %+v", record.Context)
	}
	for _, expected := range []struct {
		token    string
		mode     authentication.Mode
		clientID string
	}{
		{
			token: "cG9ydHdheS10ZXN0LXNoYXJlZC10b2tlbi0wMDAwMDE",
			mode:  authentication.ModeShared,
		},
		{
			token:    "cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE",
			mode:     authentication.ModeManaged,
			clientID: "internal-a",
		},
	} {
		selector := authentication.Selector(expected.token)
		record, exists := snapshot.Resolve(selector[:])
		if !exists {
			t.Fatalf("%s authentication record was not indexed", expected.mode)
		}
		if record.Context.Mode != expected.mode ||
			record.Context.ClientID != expected.clientID {
			t.Fatalf("unexpected %s authentication context: %+v", expected.mode, record.Context)
		}
	}
}

func TestLoadServerRejectsManagedUnavailablePublicScheme(t *testing.T) {
	configurationDirectory := t.TempDir()
	managedDirectory := filepath.Join(configurationDirectory, "managed")
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, filepath.Join(managedDirectory, "web.yaml"), `
authentication:
  client_id: managed-web
  token: cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE
configuration:
  revision: 1
  proxies:
    - name: web
      type: http
      local:
        ip: 127.0.0.1
        port: 8080
      public:
        schemes: [http]
        domain: app.example.com
`)
	serverPath := filepath.Join(configurationDirectory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
authentication:
  managed_clients_path: managed
`)

	if _, err := LoadServer(serverPath); err == nil ||
		!strings.Contains(err.Error(), "requires the public HTTP listener") {
		t.Fatalf("managed unavailable scheme error = %v", err)
	}
}

func TestLoadServerRejectsDuplicateTokensAcrossModes(t *testing.T) {
	configurationDirectory := t.TempDir()
	governedDirectory := filepath.Join(configurationDirectory, "governed")
	managedDirectory := filepath.Join(configurationDirectory, "managed")
	if err := os.Mkdir(governedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	duplicateToken := "cG9ydHdheS10ZXN0LWR1cGxpY2F0ZS10b2tlbi0wMDA"
	writeTestConfiguration(t, filepath.Join(governedDirectory, "customer-a.yaml"), `
authentication:
  client_id: customer-a
  token: `+duplicateToken+`
permissions:
  proxies:
    tcp:
      port_ranges:
        - start: 20000
          end: 20999
`)
	writeTestConfiguration(t, filepath.Join(managedDirectory, "internal-a.yaml"), `
authentication:
  client_id: internal-a
  token: `+duplicateToken+`
configuration:
  revision: 1
  proxies: []
`)
	serverPath := filepath.Join(configurationDirectory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
authentication:
  governed_clients_path: governed
  managed_clients_path: managed
`)

	_, err := LoadServer(serverPath)
	if err == nil || !strings.Contains(err.Error(), "globally unique") {
		t.Fatalf("expected duplicate Token rejection, got %v", err)
	}
}

func TestLoadServerRejectsDuplicateClientIDsAcrossManagedModes(t *testing.T) {
	configurationDirectory := t.TempDir()
	governedDirectory := filepath.Join(configurationDirectory, "governed")
	managedDirectory := filepath.Join(configurationDirectory, "managed")
	if err := os.Mkdir(governedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, filepath.Join(governedDirectory, "duplicate.yaml"), `
authentication:
  client_id: duplicate
  token: cG9ydHdheS10ZXN0LWdvdmVybmVkLXRva2VuLTAwMDE
permissions: {}
`)
	writeTestConfiguration(t, filepath.Join(managedDirectory, "duplicate.yaml"), `
authentication:
  client_id: duplicate
  token: cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE
configuration:
  revision: 1
  proxies: []
`)
	serverPath := filepath.Join(configurationDirectory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
authentication:
  governed_clients_path: governed
  managed_clients_path: managed
`)

	_, err := LoadServer(serverPath)
	if err == nil || !strings.Contains(err.Error(), "both governed and managed") {
		t.Fatalf("expected duplicate ClientID rejection, got %v", err)
	}
}

func TestLoadServerRejectsRemovedTokenField(t *testing.T) {
	serverPath := filepath.Join(t.TempDir(), "server.yaml")
	writeTestConfiguration(t, serverPath, `
authentication:
  token: removed-server-token-field-with-at-least-32-bytes
`)

	if _, err := LoadServer(serverPath); err == nil {
		t.Fatal("expected removed authentication.token field to be rejected")
	}
}

func TestValidateManagedProxiesRejectsPublicBindingConflicts(t *testing.T) {
	tests := []struct {
		name    string
		proxies []ProxyConfig
	}{
		{
			name: "duplicate TCP port",
			proxies: []ProxyConfig{
				{Name: "first", Type: "tcp", Local: EndpointConfig{IP: "127.0.0.1", Port: 1}, Public: ProxyPublicConfig{Port: 20000}},
				{Name: "second", Type: "tcp", Local: EndpointConfig{IP: "127.0.0.1", Port: 2}, Public: ProxyPublicConfig{Port: 20000}},
			},
		},
		{
			name: "duplicate UDP port",
			proxies: []ProxyConfig{
				{Name: "first", Type: "udp", Local: EndpointConfig{IP: "127.0.0.1", Port: 1}, Public: ProxyPublicConfig{Port: 20000}},
				{Name: "second", Type: "udp", Local: EndpointConfig{IP: "127.0.0.1", Port: 2}, Public: ProxyPublicConfig{Port: 20000}},
			},
		},
		{
			name: "duplicate HTTP domain",
			proxies: []ProxyConfig{
				{Name: "first", Type: "http", Local: EndpointConfig{IP: "127.0.0.1", Port: 1}, Public: ProxyPublicConfig{Domain: "app.example.com", Schemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP}}},
				{Name: "second", Type: "http", Local: EndpointConfig{IP: "127.0.0.1", Port: 2}, Public: ProxyPublicConfig{Domain: "app.example.com", Schemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP}}},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateManagedProxies(test.proxies); err == nil {
				t.Fatal("expected managed public binding conflict rejection")
			}
		})
	}
}

func TestProxyLocalIPDefaultsConsistently(t *testing.T) {
	clientConfiguration := DefaultClient()
	clientConfiguration.Authentication.Token = "cG9ydHdheS10ZXN0LWNsaWVudC10b2tlbi0wMDAwMDA"
	clientConfiguration.Proxies = []ProxyConfig{{
		Name: "client-proxy", Type: "tcp", Local: EndpointConfig{Port: 22}, Public: ProxyPublicConfig{Port: 22022},
	}}
	if err := validateClient(clientConfiguration); err != nil {
		t.Fatalf("validate client proxies: %v", err)
	}
	if clientConfiguration.Proxies[0].Local.IP != "127.0.0.1" {
		t.Fatalf("unexpected client local IP %q", clientConfiguration.Proxies[0].Local.IP)
	}

	managedProxies := []ProxyConfig{{
		Name: "managed-proxy", Type: "tcp", Local: EndpointConfig{Port: 22}, Public: ProxyPublicConfig{Port: 22023},
	}}
	if err := ValidateManagedProxies(managedProxies); err != nil {
		t.Fatalf("validate managed proxies: %v", err)
	}
	if managedProxies[0].Local.IP != "127.0.0.1" {
		t.Fatalf("unexpected managed local IP %q", managedProxies[0].Local.IP)
	}
}

func TestValidateEndpointIPsRequireCanonicalForm(t *testing.T) {
	clientConfiguration := DefaultClient()
	clientConfiguration.Authentication.Token = "cG9ydHdheS10ZXN0LWNsaWVudC10b2tlbi0wMDAwMDA"
	clientConfiguration.Proxies = []ProxyConfig{{
		Name: "client-proxy", Type: "tcp",
		Local:  EndpointConfig{IP: "2001:0db8::1", Port: 22},
		Public: ProxyPublicConfig{Port: 22022},
	}}
	if err := validateClient(clientConfiguration); err == nil {
		t.Fatal("expected non-canonical proxy local IP rejection")
	}

	serverConfiguration := DefaultServer()
	sharedToken := "cG9ydHdheS10ZXN0LXNlcnZlci10b2tlbi0wMDAwMDA"
	serverConfiguration.Authentication.SharedToken = &sharedToken
	serverConfiguration.Proxies.BindIP = "2001:0db8::1"
	if err := validateServer(serverConfiguration); err == nil {
		t.Fatal("expected non-canonical proxy bind IP rejection")
	}
}

func TestLoadManagedClientAppliesProxyDefaults(t *testing.T) {
	directory := t.TempDir()
	writeTestConfiguration(t, filepath.Join(directory, "managed-client.yaml"), `
authentication:
  client_id: managed-client
  token: cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE
configuration:
  revision: 1
  proxies:
    - name: ssh
      type: tcp
      local:
        port: 22
      public:
        port: 22022
`)

	clients, err := loadManagedClients(directory, nil)
	if err != nil {
		t.Fatal(err)
	}
	proxy := clients["managed-client"].Configuration.Proxies[0]
	if proxy.Local.IP != "127.0.0.1" {
		t.Fatalf("unexpected managed local IP %q", proxy.Local.IP)
	}
}

func TestLoadManagedClientAllowsFileNameIndependentOfClientID(t *testing.T) {
	directory := t.TempDir()
	writeTestConfiguration(t, filepath.Join(directory, "customer-node.yaml"), `
authentication:
  client_id: managed-client
  token: cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE
configuration:
  revision: 1
  proxies: []
`)

	clients, err := loadManagedClients(directory, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := clients["managed-client"]; !exists {
		t.Fatal("managed client was not indexed by its configured client ID")
	}
}

func TestValidateManagedClientConflictsRejectsGlobalBindings(t *testing.T) {
	tests := []struct {
		name        string
		firstProxy  ProxyConfig
		secondProxy ProxyConfig
		errorText   string
	}{
		{
			name: "TCP port",
			firstProxy: ProxyConfig{
				Name: "first", Type: "tcp", Public: ProxyPublicConfig{Port: 20000},
			},
			secondProxy: ProxyConfig{
				Name: "second", Type: "tcp", Public: ProxyPublicConfig{Port: 20000},
			},
			errorText: "managed TCP remote port",
		},
		{
			name: "UDP port",
			firstProxy: ProxyConfig{
				Name: "first", Type: "udp", Public: ProxyPublicConfig{Port: 20000},
			},
			secondProxy: ProxyConfig{
				Name: "second", Type: "udp", Public: ProxyPublicConfig{Port: 20000},
			},
			errorText: "managed UDP remote port",
		},
		{
			name: "HTTP domain",
			firstProxy: ProxyConfig{
				Name: "first", Type: "http", Public: ProxyPublicConfig{Domain: "app.example.com", Schemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP}},
			},
			secondProxy: ProxyConfig{
				Name: "second", Type: "http", Public: ProxyPublicConfig{Domain: "app.example.com", Schemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP}},
			},
			errorText: "managed HTTP domain",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clients := map[string]ManagedClientConfig{
				"client-a": {
					Authentication: ClientAuthenticationConfig{ClientID: "client-a"},
					Configuration: ManagedConfiguration{
						Revision: 1,
						Proxies:  []ProxyConfig{test.firstProxy},
					},
				},
				"client-b": {
					Authentication: ClientAuthenticationConfig{ClientID: "client-b"},
					Configuration: ManagedConfiguration{
						Revision: 1,
						Proxies:  []ProxyConfig{test.secondProxy},
					},
				},
			}
			if err := validateManagedClientConflicts(clients); err == nil ||
				!strings.Contains(err.Error(), test.errorText) {
				t.Fatalf("expected global managed conflict rejection, got %v", err)
			}
		})
	}
}

func TestLoadServerRejectsManagedGlobalBindingConflict(t *testing.T) {
	configurationDirectory := t.TempDir()
	managedDirectory := filepath.Join(configurationDirectory, "managed")
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	for index, clientID := range []string{"client-a", "client-b"} {
		writeTestConfiguration(
			t,
			filepath.Join(managedDirectory, fmt.Sprintf("record-%d.yaml", index)),
			fmt.Sprintf(`
authentication:
  client_id: %s
  token: %s
configuration:
  revision: 1
  proxies:
    - name: ssh
      type: tcp
      local:
        ip: 127.0.0.1
        port: 22
      public:
        port: 22022
`, clientID, []string{
				"cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE",
				"cG9ydHdheS10ZXN0LWdvdmVybmVkLXRva2VuLTAwMDE",
			}[index]),
		)
	}
	serverPath := filepath.Join(configurationDirectory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
authentication:
  managed_clients_path: managed
`)

	if _, err := LoadServer(serverPath); err == nil ||
		!strings.Contains(err.Error(), "managed TCP remote port") {
		t.Fatalf("expected startup managed binding conflict rejection, got %v", err)
	}
}

func TestValidateGovernedPermissionsRequiresRulesForAllowedTypes(t *testing.T) {
	tests := []struct {
		name        string
		permissions GovernedPermissions
	}{
		{
			name: "TCP without ranges",
			permissions: GovernedPermissions{
				Proxies: GovernedProxyPermissions{
					TCP: &ProxyPermission{}, Limits: DefaultProxyPermissionLimits(),
				},
				Forwards: GovernedForwardPermissions{Limits: DefaultForwardPermissionLimits()},
			},
		},
		{
			name: "UDP without ranges",
			permissions: GovernedPermissions{
				Proxies: GovernedProxyPermissions{
					UDP: &ProxyPermission{}, Limits: DefaultProxyPermissionLimits(),
				},
				Forwards: GovernedForwardPermissions{Limits: DefaultForwardPermissionLimits()},
			},
		},
		{
			name: "HTTP without domains",
			permissions: GovernedPermissions{
				Proxies: GovernedProxyPermissions{
					HTTP: &HTTPPermission{}, Limits: DefaultProxyPermissionLimits(),
				},
				Forwards: GovernedForwardPermissions{Limits: DefaultForwardPermissionLimits()},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateGovernedPermissions(test.permissions); err == nil {
				t.Fatal("expected governed rule presence rejection")
			}
		})
	}

	valid := GovernedPermissions{
		Proxies: GovernedProxyPermissions{
			Limits: DefaultProxyPermissionLimits(),
			TCP:    &ProxyPermission{PortRanges: []PortRange{{Start: 20000, End: 20999}}},
			UDP:    &ProxyPermission{PortRanges: []PortRange{{Start: 30000, End: 30999}}},
			HTTP: &HTTPPermission{
				PublicSchemes: []protocol.HTTPPublicScheme{
					protocol.HTTPPublicSchemeHTTP,
					protocol.HTTPPublicSchemeHTTPS,
				},
				Domains: []string{"app.example.com"},
			},
		},
		Forwards: GovernedForwardPermissions{Limits: DefaultForwardPermissionLimits()},
	}
	if err := validateGovernedPermissions(valid); err != nil {
		t.Fatalf("valid governed permissions were rejected: %v", err)
	}
	valid.Proxies.TCP.PortRanges = []PortRange{
		{Start: 22000, End: 22099},
		{Start: 20000, End: 20999},
	}
	if err := validateGovernedPermissions(valid); err == nil {
		t.Fatal("expected unsorted governed port range rejection")
	}
}

func TestLoadGovernedClientAppliesDefaultPermissionLimits(t *testing.T) {
	directory := t.TempDir()
	writeTestConfiguration(t, filepath.Join(directory, "customer-a.yaml"), `
authentication:
  client_id: customer-a
  token: cG9ydHdheS10ZXN0LWdvdmVybmVkLXRva2VuLTAwMDE
`)

	clients, err := loadGovernedClients(directory, nil)
	if err != nil {
		t.Fatal(err)
	}
	if actual := clients["customer-a"].Permissions.Proxies.Limits; actual != DefaultProxyPermissionLimits() {
		t.Fatalf("unexpected governed permission defaults: %+v", actual)
	}
	if actual := clients["customer-a"].Permissions.Forwards.Limits; actual != DefaultForwardPermissionLimits() {
		t.Fatalf("unexpected governed Forward defaults: %+v", actual)
	}
}

func TestLoadGovernedClientRejectsPermissionLimitOutsideHardBoundary(t *testing.T) {
	tests := []struct {
		name  string
		field string
		value int
	}{
		{name: "zero", field: "max_total", value: 0},
		{
			name:  "proxy overflow",
			field: "max_total",
			value: hardMaxBindingsPerClient + 1,
		},
		{
			name:  "active link overflow",
			field: "max_active_links",
			value: hardMaxActiveLinksPerClient + 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			writeTestConfiguration(t, filepath.Join(directory, "customer-a.yaml"), fmt.Sprintf(`
authentication:
  client_id: customer-a
  token: cG9ydHdheS10ZXN0LWdvdmVybmVkLXRva2VuLTAwMDE
permissions:
  proxies:
    limits:
      %s: %d
`, test.field, test.value))

			if _, err := loadGovernedClients(directory, nil); err == nil ||
				!strings.Contains(err.Error(), test.field) {
				t.Fatalf("expected %s rejection, got %v", test.field, err)
			}
		})
	}
}

func TestValidateManagedProxiesRejectsHardLimitOverflow(t *testing.T) {
	proxies := make([]ProxyConfig, hardMaxBindingsPerClient+1)
	for index := range proxies {
		proxies[index] = ProxyConfig{
			Name:   fmt.Sprintf("tcp-%d", index),
			Type:   "tcp",
			Local:  EndpointConfig{IP: "127.0.0.1", Port: 1},
			Public: ProxyPublicConfig{Port: uint16(20000 + index)},
		}
	}
	if err := ValidateManagedProxies(proxies); err == nil ||
		!strings.Contains(err.Error(), "at most 128") {
		t.Fatalf("expected managed proxy hard limit rejection, got %v", err)
	}
}

func TestLoadServerRejectsManagedProxyHardLimitOverflow(t *testing.T) {
	configurationDirectory := t.TempDir()
	managedDirectory := filepath.Join(configurationDirectory, "managed")
	if err := os.Mkdir(managedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	var managed strings.Builder
	managed.WriteString(`
authentication:
  client_id: managed-client
  token: cG9ydHdheS10ZXN0LW1hbmFnZWQtdG9rZW4tMDAwMDE
configuration:
  revision: 1
  proxies:
`)
	for index := range hardMaxBindingsPerClient + 1 {
		fmt.Fprintf(&managed, `
    - name: tcp-%d
      type: tcp
      local:
        ip: 127.0.0.1
        port: 1
      public:
        port: %d
`, index, 20000+index)
	}
	writeTestConfiguration(
		t,
		filepath.Join(managedDirectory, "managed-client.yaml"),
		managed.String(),
	)
	serverPath := filepath.Join(configurationDirectory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
authentication:
  managed_clients_path: managed
`)

	if _, err := LoadServer(serverPath); err == nil ||
		!strings.Contains(err.Error(), "at most 128") {
		t.Fatalf("expected managed startup hard limit rejection, got %v", err)
	}
}

func TestServerSourceManifestDetectsAuthenticationFileChange(t *testing.T) {
	configurationDirectory := t.TempDir()
	governedDirectory := filepath.Join(configurationDirectory, "governed")
	if err := os.Mkdir(governedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(configurationDirectory, "server.yaml")
	writeTestConfiguration(t, serverPath, `
authentication:
  governed_clients_path: governed
`)
	clientPath := filepath.Join(governedDirectory, "customer-a.yaml")
	writeTestConfiguration(t, clientPath, `
authentication:
  client_id: customer-a
  token: cG9ydHdheS10ZXN0LWdvdmVybmVkLXRva2VuLTAwMDE
permissions: {}
`)
	configuration, err := LoadServer(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, err := ServerSourcesUnchanged(configuration)
	if err != nil || !unchanged {
		t.Fatalf("stable sources were not recognized: unchanged=%t, err=%v", unchanged, err)
	}
	before, err := serverSourceManifest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	writeTestConfiguration(t, clientPath, `
authentication:
  client_id: customer-a
  token: cG9ydHdheS10ZXN0LWNoYW5nZWQtdG9rZW4tMDAwMDA
permissions: {}
`)
	after, err := serverSourceManifest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if before.digest == after.digest {
		t.Fatal("authentication file change did not change the source manifest")
	}
	unchanged, err = ServerSourcesUnchanged(configuration)
	if err != nil || unchanged {
		t.Fatalf("changed source was skipped: unchanged=%t, err=%v", unchanged, err)
	}
}

func TestAuthenticationFilesRejectsDirectoryTotalSizeLimit(t *testing.T) {
	directory := t.TempDir()
	for index := range 17 {
		path := filepath.Join(directory, fmt.Sprintf("client-%02d.yaml", index))
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(maxAuthenticationFileBytes); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := scanAuthenticationFiles(directory, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "total bytes") {
		t.Fatalf("expected authentication directory total size rejection, got %v", err)
	}
}

func TestAuthenticationFilesRejectsDirectorySymlink(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "clients")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := scanAuthenticationFiles(link, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "without symbolic links") {
		t.Fatalf("expected authentication directory symlink rejection, got %v", err)
	}
}

func TestReadAuthenticationFileRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target.yaml")
	writeTestConfiguration(t, target, "client_id: target")
	link := filepath.Join(directory, "client.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := scanAuthenticationFiles(directory, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "without symbolic links") {
		t.Fatalf("expected authentication file symlink rejection, got %v", err)
	}
}

func TestReadAuthenticationFileEnforcesReadLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.yaml")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxAuthenticationFileBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := scanAuthenticationFiles(filepath.Dir(path), nil, nil); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected authentication file size rejection, got %v", err)
	}
}

func writeTestConfiguration(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.TrimSpace(content)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSourceDigestTracksDecodedBytesAcrossReplacement(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yaml")
	writeTestConfiguration(t, path, "log_level: info\n")
	candidate := newSourceDigest(path, []byte("log_level: debug\n"))
	configuration := ServerConfig{SourcePath: path, SourceDigest: hex.EncodeToString(candidate.Sum(nil))}
	unchanged, err := ServerSourcesUnchanged(configuration)
	if err != nil || unchanged {
		t.Fatalf("incorrect main file match: %v, %v", unchanged, err)
	}

	// Restore the original file from inside the decoder, between the two passes.
	writeTestConfiguration(t, path, "log_level: debug\n")
	digest := newSourceDigest("", nil)
	err = scanAuthenticationFiles(directory, digest, func(file string, data []byte) error {
		writeTestConfiguration(t, file, "log_level: info\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	configuration = ServerConfig{Authentication: ServerAuthenticationConfig{GovernedClientsPath: directory}, SourceDigest: hex.EncodeToString(digest.Sum(nil))}
	if unchanged, err := ServerSourcesUnchanged(configuration); err != nil || unchanged {
		t.Fatalf("incorrect directory match: %v, %v", unchanged, err)
	}
}
func TestAuthenticationScanRejectsReplacementAfterEnumeration(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"b.yaml", "a.yaml", "replacement.tmp"} {
		writeTestConfiguration(t, filepath.Join(directory, name), "log_level: info")
	}
	var decoded []string
	err := scanAuthenticationFiles(directory, nil, func(path string, _ []byte) error {
		decoded = append(decoded, filepath.Base(path))
		return os.Rename(filepath.Join(directory, "replacement.tmp"), filepath.Join(directory, "b.yaml"))
	})
	if err == nil || !strings.Contains(err.Error(), "changed while opening") || strings.Join(decoded, ",") != "a.yaml" {
		t.Fatalf("decoded=%v, error=%v", decoded, err)
	}
}
func TestAuthenticationScanAcrossDirectoryBatches(t *testing.T) {
	directory := t.TempDir()
	const count = 131
	for i := count - 1; i >= 0; i-- {
		writeTestConfiguration(t, filepath.Join(directory, fmt.Sprintf("%03d.yaml", i)), "log_level: info")
	}
	writeTestConfiguration(t, filepath.Join(directory, "ignore.tmp"), "ignored")
	decoded := 0
	err := scanAuthenticationFiles(directory, nil, func(path string, _ []byte) error {
		if filepath.Base(path) != fmt.Sprintf("%03d.yaml", decoded) {
			return fmt.Errorf("unexpected file %q at index %d", path, decoded)
		}
		decoded++
		return nil
	})
	if err != nil || decoded != count {
		t.Fatalf("decoded %d of %d files: %v", decoded, count, err)
	}
}
