package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
	"gopkg.in/yaml.v3"
)

func TestHTTPProxyOverQUICEndToEnd(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read backend request body: %v", err)
			return
		}
		writer.Header().Set("X-Backend", "quic")
		writer.WriteHeader(http.StatusCreated)
		_, _ = writer.Write(body)
	}))
	t.Cleanup(backend.Close)
	backendAddress := backend.Listener.Addr().(*net.TCPAddr)

	serverConfiguration, clientConfiguration := testTransportConfigurations(t, transport.TypeQUIC)
	httpAddress := reserveTCPAddress(t)
	serverConfiguration.Proxies.HTTP.Listeners.HTTP.ListenAddress = httpAddress.String()
	clientConfiguration.Authentication.ClientID = "http-quic-end-to-end-client"
	clientConfiguration.Proxies = []config.ProxyConfig{{
		Name: "web", Type: "http",
		Local: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(backendAddress.Port)},
		Public: config.ProxyPublicConfig{Domain: "app.example.com",
			Schemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP}},
	}}
	// Run from outside the YAML directory so both sides must resolve their own files.
	directory := filepath.Dir(serverConfiguration.Transport.QUIC.CertFile)
	serverConfiguration.Transport.QUIC.CertFile = filepath.Base(serverConfiguration.Transport.QUIC.CertFile)
	serverConfiguration.Transport.QUIC.KeyFile = filepath.Base(serverConfiguration.Transport.QUIC.KeyFile)
	clientConfiguration.Transport.QUIC.CAFile = filepath.Base(clientConfiguration.Transport.QUIC.CAFile)
	writeConfig := func(name string, value any) string {
		t.Helper()
		data, err := yaml.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	server, err := config.LoadServer(writeConfig("server.yaml", map[string]any{
		"authentication": serverConfiguration.Authentication, "transport": serverConfiguration.Transport,
		"proxies": serverConfiguration.Proxies,
	}))
	if err != nil {
		t.Fatal(err)
	}
	client, err := config.LoadClient(writeConfig("client.yaml", clientConfiguration))
	if err != nil {
		t.Fatal(err)
	}
	startTestServices(t, server, client)

	visitor := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer visitor.CloseIdleConnections()
	var response *http.Response
	deadline := time.Now().Add(10 * time.Second)
	for {
		request, err := http.NewRequest(
			http.MethodPost,
			"http://"+httpAddress.String()+"/quic",
			strings.NewReader("HTTP over Portway QUIC"),
		)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "app.example.com"
		response, err = visitor.Do(request)
		if err == nil && response.StatusCode == http.StatusCreated {
			break
		}
		if response != nil {
			response.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("HTTP over QUIC proxy did not become ready: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "HTTP over Portway QUIC" ||
		response.Header.Get("X-Backend") != "quic" {
		t.Fatalf("unexpected HTTP over QUIC response: header=%q body=%q",
			response.Header.Get("X-Backend"), body)
	}
}

func reserveUDPAddress(t testing.TB) *net.UDPAddr {
	t.Helper()
	connection, err := net.ListenUDP("udp", &net.UDPAddr{
		IP: net.ParseIP("127.0.0.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	address := connection.LocalAddr().(*net.UDPAddr)
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func writeQUICServerCertificate(t testing.TB) (string, string) {
	return writeServerCertificateForDNSNames(t, "localhost")
}

func writeServerCertificateForDNSNames(t testing.TB, dnsNames ...string) (string, string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	certificateDER, err := x509.CreateCertificate(
		rand.Reader,
		&template,
		&template,
		&privateKey.PublicKey,
		privateKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificateFile := filepath.Join(directory, "server.crt")
	keyFile := filepath.Join(directory, "server.key")
	if err := os.WriteFile(certificateFile, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certificateDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privateKeyDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certificateFile, keyFile
}
