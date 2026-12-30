package token

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/security/ipfilter"
)

func testAuthenticationStore(t testing.TB, token string) *authentication.Store {
	t.Helper()
	snapshot, err := authentication.NewSnapshot([]authentication.Record{{
		Context: authentication.Context{Mode: authentication.ModeShared},
		Token:   token,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return authentication.NewStore(snapshot)
}

func TestTCPServerRejectsDeniedSourceBeforeAuthentication(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(rulesPath, []byte("127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sourceFilter, err := ipfilter.New(
		ctx,
		logging.New("tcp-filter-test"),
		rulesPath,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer sourceFilter.Close()
	server, err := NewServer(
		ctx,
		"127.0.0.1:0",
		testAuthenticationStore(t, "test-token-with-at-least-32-random-bytes"),
		8,
		sourceFilter,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	if _, err := DialToken(
		ctx,
		server.listener.Addr().String(),
		"test-token-with-at-least-32-random-bytes",
		protocol.RoleControl,
	); err == nil {
		t.Fatal("DialToken() succeeded for a denied source")
	}
}

func TestTCPServerPreservesHalfCloseWithSourceFilter(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(rulesPath, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sourceFilter, err := ipfilter.New(
		ctx,
		logging.New("tcp-filter-test"),
		rulesPath,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer sourceFilter.Close()
	server, err := NewServer(
		ctx,
		"127.0.0.1:0",
		testAuthenticationStore(t, "test-token-with-at-least-32-random-bytes"),
		8,
		sourceFilter,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	client := NewClient(server.listener.Addr().String(), "test-token-with-at-least-32-random-bytes")
	session, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	control, err := server.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Stream.Close()
	// A change to the next control dial must not redirect the live generation.
	client.address = "invalid"
	clientConnection, err := session.OpenDataStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer clientConnection.Close()
	serverInbound, err := server.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer serverInbound.Stream.Close()
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := session.OpenDataStream(ctx); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed session accepted a new dial: %v", err)
	}

	// An already transferred TCP stream is owned by its Link.
	if _, err := clientConnection.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := clientConnection.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite() error = %v", err)
	}
	request, err := io.ReadAll(serverInbound.Stream)
	if err != nil {
		t.Fatalf("server ReadAll() error = %v", err)
	}
	if string(request) != "request" {
		t.Fatalf("server received %q, want request", request)
	}
	if _, err := serverInbound.Stream.Write([]byte("response after EOF")); err != nil {
		t.Fatal(err)
	}
	if err := serverInbound.Stream.CloseWrite(); err != nil {
		t.Fatalf("server CloseWrite() error = %v", err)
	}
	response, err := io.ReadAll(clientConnection)
	if err != nil {
		t.Fatalf("client ReadAll() error = %v", err)
	}
	if string(response) != "response after EOF" {
		t.Fatalf("client received %q, want response after EOF", response)
	}
}

func TestHandshakeWireVersion(t *testing.T) {
	header := makeHandshakeHeader(protocol.RoleControl)
	if version := header[4]; version != 1 {
		t.Fatalf("TCP handshake version = %d, want 1", version)
	}
	header[4]++
	if err := validateHandshakeHeader(header, protocol.RoleControl); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unexpected version error = %v", err)
	}
}

func TestTokenHandshakeAndEncryptedExchange(t *testing.T) {
	t.Parallel()

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	type serverResult struct {
		connection net.Conn
		role       protocol.Role
		err        error
	}
	serverResults := make(chan serverResult, 1)
	go func() {
		connection, role, _, err := serverTokenHandshake(
			context.Background(),
			serverRaw,
			testAuthenticationStore(t, "test-token-with-at-least-32-random-bytes"),
			nil,
		)
		serverResults <- serverResult{connection: connection, role: role, err: err}
	}()

	clientConnection, err := clientTokenHandshake(
		context.Background(),
		clientRaw,
		"test-token-with-at-least-32-random-bytes",
		protocol.RoleControl,
	)
	if err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	serverHandshake := <-serverResults
	if serverHandshake.err != nil {
		t.Fatalf("server handshake failed: %v", serverHandshake.err)
	}
	if serverHandshake.role != protocol.RoleControl {
		t.Fatalf("unexpected role: %v", serverHandshake.role)
	}

	message := []byte("encrypted control payload")
	writeErrors := make(chan error, 1)
	go func() {
		_, writeErr := clientConnection.Write(message)
		writeErrors <- writeErr
	}()

	received := make([]byte, len(message))
	if _, err := io.ReadFull(serverHandshake.connection, received); err != nil {
		t.Fatalf("read encrypted payload: %v", err)
	}
	if err := <-writeErrors; err != nil {
		t.Fatalf("write encrypted payload: %v", err)
	}
	if string(received) != string(message) {
		t.Fatalf("unexpected payload: %q", received)
	}
}

func TestTokenHandshakeRejectsUnknownSelector(t *testing.T) {
	t.Parallel()
	credentials := testAuthenticationStore(t, "server-token-with-at-least-32-random-bytes")
	selector := authentication.Selector("unregistered")
	substitute, _ := credentials.ResolveForHandshake(selector[:])
	for _, test := range []struct {
		name, token string
	}{
		{"wrong token", "different-token-with-at-least-32-random-bytes"},
		{"valid proof without a record", substitute.Token},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()

			serverErrors := make(chan error, 1)
			go func() {
				_, _, _, err := serverTokenHandshake(t.Context(), serverRaw, credentials, nil)
				serverErrors <- err
			}()
			_, clientErr := clientTokenHandshake(t.Context(), clientRaw, test.token, protocol.RoleControl)
			clientRaw.Close()
			serverErr := <-serverErrors
			if serverErr == nil {
				t.Fatal("server accepted an unknown selector")
			}
			if test.token == substitute.Token {
				if clientErr != nil || !errors.Is(serverErr, ErrAuthentication) {
					t.Fatalf("expected server rejection after proof exchange, client=%v server=%v", clientErr, serverErr)
				}
			} else if !errors.Is(clientErr, ErrAuthentication) {
				t.Fatalf("expected client authentication error, got %v", clientErr)
			}
		})
	}
}

func TestTokenHandshakeRejectsDisallowedRoleBeforeProof(t *testing.T) {
	t.Parallel()

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	serverErrors := make(chan error, 1)
	go func() {
		_, _, _, err := serverTokenHandshake(
			context.Background(),
			serverRaw,
			testAuthenticationStore(t, "test-token-with-at-least-32-random-bytes"),
			[]protocol.Role{protocol.RoleControl},
		)
		serverRaw.Close()
		serverErrors <- err
	}()

	_, clientErr := clientTokenHandshake(
		context.Background(),
		clientRaw,
		"test-token-with-at-least-32-random-bytes",
		protocol.RoleData,
	)
	if clientErr == nil {
		t.Fatal("client completed a handshake for a disallowed role")
	}
	if serverErr := <-serverErrors; !errors.Is(serverErr, ErrProtocol) {
		t.Fatalf("expected protocol error, got %v", serverErr)
	}
}
