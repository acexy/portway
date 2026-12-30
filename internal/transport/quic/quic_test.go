package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/security/ipfilter"
	"github.com/acexy/portway/internal/transport"
)

const testToken = "test-token-with-at-least-32-random-bytes"

func TestClientTLSConfigUsesExplicitCAAsExclusiveTrustStore(t *testing.T) {
	certificateFile, _ := writeTestCertificate(t)
	tlsConfig, err := newClientTLSConfig("localhost", certificateFile)
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig.RootCAs == nil {
		t.Fatal("explicit CA file did not create a root certificate pool")
	}
	if subjects := tlsConfig.RootCAs.Subjects(); len(subjects) != 1 {
		t.Fatalf("explicit CA root subject count = %d, want 1", len(subjects))
	}
}

func newTestServer(t testing.TB, ctx context.Context, filter *ipfilter.Filter) (*Server, ClientConfig) {
	t.Helper()
	certificateFile, keyFile := writeTestCertificate(t)
	snapshot, err := authentication.NewSnapshot([]authentication.Record{{
		Context: authentication.Context{Mode: authentication.ModeShared},
		Token:   testToken,
	}})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(ctx, ServerConfig{
		Address:     "127.0.0.1:0",
		CertFile:    certificateFile,
		KeyFile:     keyFile,
		Credentials: authentication.NewStore(snapshot),
	}, 8, filter)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server, ClientConfig{
		Address:    server.listener.Addr().String(),
		ServerName: "localhost",
		CAFile:     certificateFile,
		Token:      testToken,
	}
}

func newTestClient(t testing.TB, configuration ClientConfig) *Client {
	t.Helper()
	client, err := NewClient(configuration)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestResolveServerAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:1", "[::1]:65535", "[fe80::1%en0]:7000"} {
		got, err := resolveServerAddress(t.Context(), address)
		if err != nil || got.String() != address {
			t.Fatalf("resolve %q = %v, %v", address, got, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := resolveServerAddress(ctx, "gateway.invalid:7000"); !errors.Is(err, context.Canceled) || transport.IsPermanent(err) {
		t.Fatalf("canceled lookup = %v", err)
	}
}

func TestQUICServerRevokesAuthenticatedConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server, configuration := newTestServer(t, ctx, nil)
	client := newTestClient(t, configuration)
	clientSession, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()
	inbound, err := server.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server.RevokeAuthentication([]authentication.Context{inbound.Authentication})

	buffer := make([]byte, 1)
	if err := clientSession.ControlStream().SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := clientSession.ControlStream().Read(buffer); err == nil {
		t.Fatal("revoked QUIC connection remained readable")
	}
	if stream, err := clientSession.OpenDataStream(ctx); err == nil {
		stream.Close()
		t.Fatal("revoked QUIC connection opened a new stream")
	}
}

func TestQUICServerRejectsDeniedSource(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(rulesPath, []byte("127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sourceFilter, err := ipfilter.New(
		ctx,
		logging.New("quic-filter-test"),
		rulesPath,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sourceFilter.Close)
	_, configuration := newTestServer(t, ctx, sourceFilter)
	client := newTestClient(t, configuration)
	if _, err := client.Connect(ctx); err == nil {
		t.Fatal("Connect() succeeded for a denied source")
	}
}

func TestQUICControlAndDataStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	server, configuration := newTestServer(t, ctx, nil)
	client := newTestClient(t, configuration)
	session, err := client.Connect(ctx)
	if err != nil {
		t.Fatalf("connect QUIC client: %v", err)
	}
	defer session.Close()

	controlInbound, err := server.Accept(ctx)
	if err != nil {
		t.Fatalf("accept QUIC control stream: %v", err)
	}
	if controlInbound.Role != protocol.RoleControl {
		t.Fatalf("unexpected control role %d", controlInbound.Role)
	}

	var limit *quicgo.StreamLimitReachedError
	if _, err := controlInbound.Stream.(*stream).connection.OpenStream(); !errors.As(err, &limit) {
		t.Fatalf("server could initiate a stream or hit an unexpected error: %v", err)
	}

	clientDataStream, err := session.OpenDataStream(ctx)
	if err != nil {
		t.Fatalf("open QUIC data stream: %v", err)
	}
	defer clientDataStream.Close()
	request := []byte("request over QUIC stream")
	if _, err := clientDataStream.Write(request); err != nil {
		t.Fatal(err)
	}
	if err := clientDataStream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	dataInbound, err := server.Accept(ctx)
	if err != nil {
		t.Fatalf("accept QUIC data stream: %v", err)
	}
	defer dataInbound.Stream.Close()
	if dataInbound.Role != protocol.RoleData {
		t.Fatalf("unexpected data role %d", dataInbound.Role)
	}
	if dataInbound.ParentControl != controlInbound.Stream ||
		dataInbound.ConnectionID != controlInbound.ConnectionID ||
		dataInbound.Generation != controlInbound.Generation {
		t.Fatal("QUIC streams from one connection did not share identity")
	}

	receivedRequest, err := io.ReadAll(dataInbound.Stream)
	if err != nil {
		t.Fatalf("read request after QUIC FIN: %v", err)
	}
	if string(receivedRequest) != string(request) {
		t.Fatalf("unexpected request %q", receivedRequest)
	}

	response := []byte("response over QUIC stream")
	if _, err := dataInbound.Stream.Write(response); err != nil {
		t.Fatal(err)
	}
	if err := dataInbound.Stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	receivedResponse, err := io.ReadAll(clientDataStream)
	if err != nil {
		t.Fatalf("read response after QUIC FIN: %v", err)
	}
	if string(receivedResponse) != string(response) {
		t.Fatalf("unexpected response %q", receivedResponse)
	}
}

func TestQUICRejectsUnknownSelector(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	server, configuration := newTestServer(t, ctx, nil)
	selector := authentication.Selector("unregistered")
	substitute, _ := server.credentials.ResolveForHandshake(selector[:])
	configuration.Token = "different-token-with-at-least-32-random-bytes"
	if _, err := newTestClient(t, configuration).Connect(ctx); !errors.Is(err, transport.ErrAuthentication) {
		t.Fatalf("expected authentication error, got %v", err)
	}
	configuration.Token = substitute.Token
	if _, err := newTestClient(t, configuration).Connect(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("expected server rejection even with a valid proof, got %v", err)
	}
}

func TestQUICConcurrentDataStreamsShareGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	server, configuration := newTestServer(t, ctx, nil)
	client := newTestClient(t, configuration)
	session, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	controlInbound, err := server.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	const streamCount = 16
	errorsChannel := make(chan error, streamCount)
	var waitGroup sync.WaitGroup
	for index := range streamCount {
		waitGroup.Go(func() {
			dataStream, openError := session.OpenDataStream(ctx)
			if openError != nil {
				errorsChannel <- openError
				return
			}
			defer dataStream.Close()
			if _, writeError := dataStream.Write([]byte{byte(index)}); writeError != nil {
				errorsChannel <- writeError
				return
			}
			if closeError := dataStream.CloseWrite(); closeError != nil {
				errorsChannel <- closeError
			}
		})
	}
	for range streamCount {
		inbound, acceptError := server.Accept(ctx)
		if acceptError != nil {
			t.Fatal(acceptError)
		}
		if inbound.Role != protocol.RoleData ||
			inbound.ConnectionID != controlInbound.ConnectionID ||
			inbound.Generation != controlInbound.Generation {
			t.Fatal("concurrent QUIC stream identity mismatch")
		}
		payload, readError := io.ReadAll(inbound.Stream)
		inbound.Stream.Close()
		if readError != nil {
			t.Fatal(readError)
		}
		if len(payload) != 1 {
			t.Fatalf("unexpected concurrent stream payload length %d", len(payload))
		}
	}
	waitGroup.Wait()
	close(errorsChannel)
	for streamError := range errorsChannel {
		if streamError != nil {
			t.Fatal(streamError)
		}
	}
}

func TestQUICReconnectUsesNewGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	server, configuration := newTestServer(t, ctx, nil)
	client := newTestClient(t, configuration)
	firstSession, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstInbound, err := server.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstSession.Close()
	if _, err := firstSession.OpenDataStream(ctx); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed generation: expected a closed connection, got %v", err)
	}

	secondSession, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer secondSession.Close()
	secondInbound, err := server.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if secondSession.Generation() <= firstSession.Generation() ||
		secondInbound.Generation <= firstInbound.Generation ||
		secondInbound.ConnectionID == firstInbound.ConnectionID {
		t.Fatal("QUIC reconnect reused an old connection generation")
	}

	// Leave a real data stream in the adapter's delivery queue at shutdown.
	data, err := secondSession.OpenDataStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	if _, err := data.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case queued := <-server.results:
		if queued.inbound.ParentControl != secondInbound.Stream {
			t.Fatal("reconnected stream has the wrong control owner")
		}
		server.results <- queued
	case <-ctx.Done():
		t.Fatal("data stream was not queued")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Accept(t.Context()); !errors.Is(err, net.ErrClosed) || len(server.results) != 0 {
		t.Fatalf("closed adapter retained an inbound stream: %v", err)
	}
}

func TestQUICRejectsUnexpectedServerName(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, configuration := newTestServer(t, ctx, nil)
	configuration.ServerName = "unexpected.example.com"
	client := newTestClient(t, configuration)
	if _, err := client.Connect(ctx); err == nil {
		t.Fatal("QUIC client accepted a certificate for a different server name")
	} else if !transport.IsPermanent(err) {
		t.Fatalf("certificate name error = %v, want permanent failure", err)
	}
}

func TestClassifyDialError(t *testing.T) {
	for _, test := range []struct {
		err       error
		permanent bool
	}{
		{&quicgo.VersionNegotiationError{}, true},
		{&quicgo.TransportError{ErrorCode: 0x178}, true},
		{&quicgo.TransportError{ErrorCode: 0x200}, false},
		{&quicgo.TransportError{ErrorCode: quicgo.ProtocolViolation}, true},
		{&quicgo.HandshakeTimeoutError{}, false},
		{errors.New("network unavailable"), false},
	} {
		if transport.IsPermanent(classifyDialError(test.err)) != test.permanent {
			t.Errorf("dial error %v: want permanent=%t", test.err, test.permanent)
		}
	}
}

func writeTestCertificate(t testing.TB) (string, string) {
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
		DNSNames:              []string{"localhost"},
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
	certificateFile := filepath.Join(t.TempDir(), "server.crt")
	keyFile := filepath.Join(t.TempDir(), "server.key")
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
