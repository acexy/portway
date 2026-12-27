package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadServerResolvesDenyFileFromMainConfiguration(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yaml")
	writeTestConfiguration(t, path, "security:\n  ip_deny_file: rules/deny.txt\n")
	configuration, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	if configuration.Security.IPDenyFile != filepath.Join(directory, "rules", "deny.txt") {
		t.Fatal("deny file did not resolve relative to the main configuration")
	}
}

func TestConfigurationErrorsDoNotEchoYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	for _, test := range []struct {
		source string
		want   string
	}{
		{"null\n", "expected a YAML mapping"},
		{"---\n", "expected a YAML mapping"},
		{"{}\n---\nMASKME: value\n", "multiple YAML documents"},
		{"virtual_network:\n  packet_channels: MASKME\n", "line 2: cannot unmarshal value into int"},
		{"http: {}\n", "line 1: unknown field"},
		{"authentication:\n  MASKME: value\n", "line 2: unknown field"},
		{"authentication:\n  token: MASKME\n", "line 2: unknown field"},
		{"MASKME: first\nMASKME: second\n", "line 2: duplicate key"},
		{"authentication: *MASKME\n", "invalid YAML"},
		{"log_level: MASKME\n", "log_level"},
		{"transport:\n  type: MASKME\n", "transport.type"},
	} {
		writeTestConfiguration(t, path, test.source)
		_, err := LoadServer(path)
		if err == nil || strings.Contains(err.Error(), "MASKME") || !strings.Contains(err.Error(), test.want) {
			t.Errorf("expected a sanitized configuration error containing %q", test.want)
		} else if strings.HasPrefix(test.want, "line ") && !strings.Contains(err.Error(), "server.yaml") {
			t.Error("decode error lacks the configuration path")
		}
	}
}

func TestServerSecurityHTTPSourceIPHeaderValidation(t *testing.T) {
	testCases := []struct {
		name         string
		header       string
		httpAddress  string
		httpsAddress string
		denyFile     string
		wantError    string
	}{
		{
			name:        "disabled",
			httpAddress: "",
		},
		{
			name:        "valid",
			header:      "X-Real-IP",
			httpAddress: "127.0.0.1:8080",
			denyFile:    "deny.txt",
		},
		{
			name:         "valid HTTPS only",
			header:       "X-Real-IP",
			httpsAddress: "127.0.0.1:8443",
			denyFile:     "deny.txt",
		},
		{
			name:        "requires deny file",
			header:      "X-Real-IP",
			httpAddress: "127.0.0.1:8080",
			wantError:   "requires security.ip_deny_file",
		},
		{
			name:      "requires HTTP listener",
			header:    "X-Real-IP",
			denyFile:  "deny.txt",
			wantError: "requires an HTTP or HTTPS listener",
		},
		{
			name:        "rejects whitespace",
			header:      " X-Real-IP",
			httpAddress: "127.0.0.1:8080",
			denyFile:    "deny.txt",
			wantError:   "must not contain surrounding whitespace",
		},
		{
			name:        "rejects invalid name",
			header:      "Bad Header",
			httpAddress: "127.0.0.1:8080",
			denyFile:    "deny.txt",
			wantError:   "must be a valid HTTP header name",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			configuration := DefaultServer()
			configuration.Security.HTTPSourceIPHeader = testCase.header
			configuration.Security.IPDenyFile = testCase.denyFile
			configuration.Proxies.HTTP.Listeners.HTTP.ListenAddress = testCase.httpAddress
			configuration.Proxies.HTTP.Listeners.HTTPS.ListenAddress = testCase.httpsAddress
			if testCase.httpsAddress != "" {
				configuration.Proxies.HTTP.Listeners.HTTPS.Certificates = []HTTPSCertificateConfig{{
					Domains:  []string{"app.example.com"},
					CertFile: "server.crt",
					KeyFile:  "server.key",
				}}
			}
			err := validateServer(configuration)
			if testCase.wantError == "" {
				if err != nil {
					t.Fatalf("validateServer() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf(
					"validateServer() error = %v, want %q",
					err,
					testCase.wantError,
				)
			}
		})
	}
}
