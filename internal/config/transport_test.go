package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/acexy/portway/internal/transport"
)

func TestClientTransportAddress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.yaml")
	writeTestConfiguration(t, path, "transport:\n  server_address: gateway.example.com:7000\nauthentication:\n  token: "+strings.Repeat("t", 40))
	client, err := LoadClient(path)
	if err != nil || client.Transport.Type != transport.TypeTCP || DefaultServer().Transport.Type != transport.TypeTCP {
		t.Fatalf("expected TCP defaults and a valid DNS endpoint: %v", err)
	}
	for _, address := range []string{"", ":7000", "host", "host:", "host:0", "host:65536", "host:http", "bad host:80", "[bad]:443", "::1:7000"} {
		client.Transport.ServerAddress = address
		if err := validateClientTransport(client.Transport); err == nil || !strings.Contains(err.Error(), "transport.server_address") {
			t.Errorf("address %q: expected a configuration error, got %v", address, err)
		}
	}
}

func TestQUICPathsResolveFromConfiguration(t *testing.T) {
	directory := t.TempDir()
	clientPath, serverPath := filepath.Join(directory, "client.yaml"), filepath.Join(directory, "server.yaml")
	writeTestConfiguration(t, clientPath, `transport:
  type: quic
  quic:
    server_name: gateway.example.com
    ca_file: ./certs/root-ca.crt
authentication:
  token: `+strings.Repeat("t", 40))
	client, err := LoadClient(clientPath)
	if err != nil || client.Transport.QUIC.CAFile != filepath.Join(directory, "certs", "root-ca.crt") {
		t.Fatalf("client CA path = %q, error = %v", client.Transport.QUIC.CAFile, err)
	}
	absoluteKey := filepath.Join(directory, "keys", "server.key")
	writeTestConfiguration(t, serverPath, `transport:
  type: quic
  quic:
    cert_file: certs/server.crt
    key_file: '`+strings.ReplaceAll(absoluteKey, "'", "''")+`'
`)
	server, err := LoadServer(serverPath)
	if err != nil || server.Transport.QUIC.CertFile != filepath.Join(directory, "certs", "server.crt") || server.Transport.QUIC.KeyFile != absoluteKey {
		t.Fatalf("server QUIC paths: %+v, error = %v", server.Transport.QUIC, err)
	}
}

func TestAuthenticationTokenRequiresMoreThan32UTF8Characters(t *testing.T) {
	testCases := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{
			name:  "generated Base64URL token",
			token: "cG9ydHdheS10ZXN0LWNsaWVudC10b2tlbi0wMDAwMDA",
		},
		{
			name:  "custom ASCII token",
			token: "dsajadf464ga8g13e8gs4gda131ad85ga3a31g4asa1444824",
		},
		{
			name:    "exactly 32 ASCII characters",
			token:   "12345678901234567890123456789012",
			wantErr: true,
		},
		{
			name:  "33 multibyte characters",
			token: strings.Repeat("密", 33),
		},
		{
			name:    "32 multibyte characters",
			token:   strings.Repeat("密", 32),
			wantErr: true,
		},
		{name: "invalid UTF-8", token: string([]byte{0xff, 0xfe}), wantErr: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := validateToken(testCase.token)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("validateToken() error = %v, wantErr %t", err, testCase.wantErr)
			}
		})
	}
}
