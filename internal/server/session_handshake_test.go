package server

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/session"
	"github.com/acexy/portway/internal/transport"
)

func TestHandleConnectionRejectsInvalidClientIdentification(t *testing.T) {
	t.Parallel()

	clientConnection, serverConnection := net.Pipe()
	defer clientConnection.Close()

	service := &Service{}
	results := make(chan error, 1)
	go func() {
		results <- service.handleConnection(context.Background(), transport.Inbound{
			Stream:        testStream{Conn: serverConnection},
			Role:          protocol.RoleControl,
			RemoteAddress: "pipe",
		})
	}()

	envelope, err := protocol.ReadControl(clientConnection)
	if err != nil {
		t.Fatalf("read server identification: %v", err)
	}
	if envelope.Type != protocol.MessageServerIdentification {
		t.Fatalf("unexpected response type: %s", envelope.Type)
	}
	if err := protocol.WriteControl(
		clientConnection,
		protocol.MessageClientIdentification,
		protocol.ClientIdentification{
			Product:  protocol.ProductClient,
			Version:  "v0.0.1",
			OS:       protocol.OperatingSystemDarwin,
			Arch:     protocol.ArchitectureARM64,
			Hostname: "invalid\nhostname",
		},
	); err != nil {
		t.Fatalf("write client identification: %v", err)
	}

	err = <-results
	if err == nil || !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("unexpected identification validation error: %v", err)
	}
}

func TestHandleConnectionRejectsUnauthorizedClientIDBeforeRegistration(t *testing.T) {
	snapshot, err := authentication.NewSnapshot([]authentication.Record{
		{Context: authentication.Context{Mode: authentication.ModeShared}, Token: "test-shared"},
		{Context: authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed"}, Token: "test-managed"},
		{Context: authentication.Context{Mode: authentication.ModeGoverned, ClientID: "governed"}, Token: "test-governed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	store := authentication.NewStore(snapshot)
	for _, test := range []struct {
		credential, clientID string
	}{
		{"test-managed", "different"},
		{"test-governed", "different"},
		{"test-shared", "managed"},
		{"test-shared", "governed"},
	} {
		t.Run(test.credential+"-"+test.clientID, func(t *testing.T) {
			clientConnection, serverConnection := net.Pipe()
			defer clientConnection.Close()
			_ = clientConnection.SetDeadline(time.Now().Add(3 * time.Second))
			service := NewService(logging.New("test"), config.DefaultServer())
			service.authenticationStore = store
			selector := authentication.Selector(test.credential)
			record, ok := store.Resolve(selector[:])
			if !ok {
				t.Fatal("fixture authentication record missing")
			}
			results := make(chan error, 1)
			go func() {
				results <- service.handleConnection(t.Context(), transport.Inbound{
					Stream: testStream{Conn: serverConnection}, Role: protocol.RoleControl,
					Authentication: record.Context, RemoteAddress: "pipe",
				})
			}()

			if _, err := protocol.ReadControl(clientConnection); err != nil {
				t.Fatalf("read server identification: %v", err)
			}
			if err := protocol.WriteControl(
				clientConnection,
				protocol.MessageClientIdentification,
				validTestClientIdentification(),
			); err != nil {
				t.Fatalf("write client identification: %v", err)
			}
			if err := protocol.WriteControl(
				clientConnection,
				protocol.MessageClientHello,
				protocol.ClientHello{
					ClientID:     test.clientID,
					Capabilities: []protocol.Capability{protocol.CapabilityJSONControl},
				},
			); err != nil {
				t.Fatalf("write client hello: %v", err)
			}
			envelope, err := protocol.ReadControl(clientConnection)
			if err != nil {
				t.Fatalf("read session error: %v", err)
			}
			var sessionError protocol.SessionError
			if envelope.Type != protocol.MessageSessionError {
				t.Fatalf("unexpected response type: %s", envelope.Type)
			}
			if err := protocol.DecodePayload(envelope, &sessionError); err != nil {
				t.Fatalf("decode session error: %v", err)
			}
			if sessionError.Code != protocol.SessionErrorAuthenticationFailed ||
				sessionError.Message != transport.ErrAuthentication.Error() ||
				sessionError.Retryable {
				t.Fatalf("unexpected session error: %+v", sessionError)
			}
			clientConnection.Close()
			if err := <-results; !errors.Is(err, transport.ErrAuthentication) {
				t.Fatalf("unexpected handler result: %v", err)
			}
			if stats := service.clientRegistry.SnapshotStats(); stats != (session.Stats{}) {
				t.Fatalf("rejected identity acquired a session: %+v", stats)
			}
		})
	}
}

func TestHandleConnectionFinishesSessionExpiredResponseBeforeClosingControlConnection(t *testing.T) {
	clientConnection, serverConnection := net.Pipe()
	defer clientConnection.Close()

	snapshot, err := authentication.NewSnapshot([]authentication.Record{{
		Context: authentication.Context{Mode: authentication.ModeShared},
		Token:   "shared-token-with-at-least-32-random-bytes",
	}})
	if err != nil {
		t.Fatal(err)
	}
	store := authentication.NewStore(snapshot)
	selector := authentication.Selector("shared-token-with-at-least-32-random-bytes")
	record, exists := store.Resolve(selector[:])
	if !exists {
		t.Fatal("shared authentication record was not indexed")
	}
	stream := &closeTrackingStream{Conn: serverConnection}
	service := &Service{
		logger:              logging.New("test"),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: store,
	}
	results := make(chan error, 1)
	go func() {
		results <- service.handleConnection(context.Background(), transport.Inbound{
			Stream:         stream,
			Role:           protocol.RoleControl,
			Authentication: record.Context,
			RemoteAddress:  "pipe",
		})
	}()

	if _, err := protocol.ReadControl(clientConnection); err != nil {
		t.Fatalf("read server identification: %v", err)
	}
	if err := protocol.WriteControl(clientConnection, protocol.MessageClientIdentification, validTestClientIdentification()); err != nil {
		t.Fatalf("write client identification: %v", err)
	}
	if err := protocol.WriteControl(clientConnection, protocol.MessageClientHello, protocol.ClientHello{
		ClientID:        "client-with-expired-session",
		ResumeSessionID: "expired-session",
		Capabilities:    []protocol.Capability{protocol.CapabilityJSONControl},
	}); err != nil {
		t.Fatalf("write client hello: %v", err)
	}
	envelope, err := protocol.ReadControl(clientConnection)
	if err != nil {
		t.Fatalf("read session error: %v", err)
	}
	var sessionError protocol.SessionError
	if err := protocol.DecodePayload(envelope, &sessionError); err != nil {
		t.Fatalf("decode session error: %v", err)
	}
	if envelope.Type != protocol.MessageSessionError || sessionError.Code != protocol.SessionErrorSessionExpired {
		t.Fatalf("unexpected rejection: type=%s error=%+v", envelope.Type, sessionError)
	}
	// The peer only closes once the server has entered the delivery window.
	if _, err := clientConnection.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	clientConnection.Close()
	if err := <-results; err != nil {
		t.Fatalf("unexpected handler result: %v", err)
	}
	if stream.closeWriteCalls != 1 || stream.closeCalls != 1 {
		t.Fatalf("rejection close behavior: CloseWrite=%d Close=%d", stream.closeWriteCalls, stream.closeCalls)
	}
}

func TestFailedRecoveryKeepsListenerUntilOriginalExpiry(t *testing.T) {
	ctx := t.Context()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	configuration := config.DefaultServer()
	snapshot, err := authentication.NewSnapshot([]authentication.Record{{
		Context: authentication.Context{Mode: authentication.ModeShared},
		Token:   strings.Repeat("x", 40),
	}})
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(configuration),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
		proxyRegistry:       proxyregistry.New(ctx, logging.New("test"), "127.0.0.1", broker, false, configuration.Proxies.HTTP.HTTPConfig),
	}
	defer service.proxyRegistry.Close()
	identity := service.authenticationStore.Load().Contexts()[0]
	old, peer := net.Pipe()
	defer old.Close()
	defer peer.Close()
	now := time.Now()
	service.clientRegistry.RegisterAuthenticated("client", "", "old", old, now, identity)
	service.clientRegistry.Activate("client", "old", now)
	service.proxyRegistry.AttachAuthenticated("client", "old", control.NewWriter(old), identity, 0)
	address := reserveTCPAddress(t)
	result := service.proxyRegistry.Sync("client", "old", proxyregistry.SyncRequest{
		Revision: 1,
		Proxies:  []protocol.ProxyDeclaration{{Name: "listener", Type: protocol.ProxyTypeTCP, RemotePort: uint16(address.Port)}},
	}, nil)
	if result.Status != proxyregistry.SyncStatusApplied {
		t.Fatalf("setup failed: %+v", result)
	}
	service.clientRegistry.Disconnect("client", "old", now)
	service.proxyRegistry.Suspend("client", "old")
	for attempt := range 3 {
		client, server := net.Pipe()
		if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- service.handleConnection(ctx, transport.Inbound{
				Stream: testStream{Conn: server}, Role: protocol.RoleControl, Authentication: identity,
			})
		}()
		if _, err := protocol.ReadControl(client); err != nil {
			t.Fatal(err)
		}
		if err := protocol.WriteControl(client, protocol.MessageClientIdentification, validTestClientIdentification()); err != nil {
			t.Fatal(err)
		}
		if err := protocol.WriteControl(client, protocol.MessageClientHello, protocol.ClientHello{
			ClientID: "client", ResumeSessionID: "old", Capabilities: []protocol.Capability{protocol.CapabilityJSONControl},
		}); err != nil {
			t.Fatal(err)
		}
		// Lose the first two Hellos, then reject an incomplete declaration.
		if attempt == 2 {
			if hello, err := protocol.ReadControl(client); err != nil || hello.Type != protocol.MessageServerHello {
				t.Fatalf("resume hello: %s, %v", hello.Type, err)
			}
			if err := protocol.WriteControlWithRequestID(client, protocol.MessageSyncConfiguration, "request", protocol.SyncConfiguration{Revision: 1}); err != nil {
				t.Fatal(err)
			}
			response, err := protocol.ReadControl(client)
			var rejection protocol.SyncConfigurationResult
			if err != nil || response.Type != protocol.MessageSyncConfigurationResult ||
				protocol.DecodePayload(response, &rejection) != nil || rejection.Status != protocol.ConfigurationSyncStatusRejected {
				t.Fatalf("expected configuration rejection, got %s, %v", response.Type, err)
			}
		}
		client.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if listener, err := net.Listen("tcp", address.String()); err == nil {
		listener.Close()
		t.Fatal("failed recovery released the listener before expiry")
	}
	_, expired := service.clientRegistry.Sweep(now.Add(session.RecoveryWindow), controlHeartbeatTimeout)
	if len(expired) != 1 || expired[0].SessionID == "old" {
		t.Fatalf("unexpected expiry: %d", len(expired))
	}
	service.proxyRegistry.Remove("client", expired[0].SessionID)
	listener, err := net.Listen("tcp", address.String())
	if err != nil {
		t.Fatalf("expired session still owns listener: %v", err)
	}
	listener.Close()
	if err := old.SetDeadline(time.Now()); err == nil {
		t.Fatal("previous control connection remained open")
	}
}

type closeTrackingStream struct {
	net.Conn
	closeCalls      int
	closeWriteCalls int
}

func (stream *closeTrackingStream) Close() error {
	stream.closeCalls++
	return stream.Conn.Close()
}

func (stream *closeTrackingStream) CloseWrite() error {
	stream.closeWriteCalls++
	return nil
}

func TestManagedInitializationFailurePreservesRecoveryDeadline(t *testing.T) {
	for _, resumeID := range []string{"", "previous"} {
		name := "new"
		if resumeID != "" {
			name = "resumed"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			configuration := config.DefaultServer()
			service := NewService(logging.New("test"), configuration)
			identity := setupManagedGeneration(t, service, 1)
			broker := link.NewBroker(ctx)
			defer broker.Close()
			service.proxyRegistry = proxyregistry.New(ctx, service.logger, "127.0.0.1", broker, false, configuration.Proxies.HTTP.HTTPConfig)
			defer service.proxyRegistry.Close()

			suspendedAt := time.Now().Add(-session.RecoveryWindow / 2)
			if resumeID != "" {
				service.clientRegistry.RegisterAuthenticated(identity.ClientID, "", resumeID, nil, suspendedAt, identity)
				if !service.clientRegistry.Activate(identity.ClientID, resumeID, suspendedAt) {
					t.Fatal("could not initialize original session")
				}
				service.clientRegistry.Disconnect(identity.ClientID, resumeID, suspendedAt)
			}
			client, server := net.Pipe()
			defer client.Close()
			if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- service.handleConnection(ctx, transport.Inbound{
					Stream: testStream{Conn: server}, Role: protocol.RoleControl, Authentication: identity,
				})
			}()
			read := func(expected protocol.MessageType) protocol.Envelope {
				t.Helper()
				envelope, err := protocol.ReadControl(client)
				if err != nil || envelope.Type != expected {
					t.Fatalf("expected %s, got %s: %v", expected, envelope.Type, err)
				}
				return envelope
			}
			send := func(kind protocol.MessageType, payload any) {
				t.Helper()
				if err := protocol.WriteControl(client, kind, payload); err != nil {
					t.Fatal(err)
				}
			}
			read(protocol.MessageServerIdentification)
			send(protocol.MessageClientIdentification, validTestClientIdentification())
			send(protocol.MessageClientHello, protocol.ClientHello{
				ClientID: identity.ClientID, ResumeSessionID: resumeID,
				Capabilities: []protocol.Capability{protocol.CapabilityJSONControl},
			})
			read(protocol.MessageServerHello)
			var preparation protocol.ManagedConfigPrepare
			if err := protocol.DecodePayload(read(protocol.MessageManagedConfigPrepare), &preparation); err != nil {
				t.Fatal(err)
			}
			status := protocol.ManagedConfigStatus{Revision: preparation.Revision, Digest: preparation.Digest}
			send(protocol.MessageManagedConfigPrepared, status)
			read(protocol.MessageManagedConfigActivate)
			send(protocol.MessageManagedConfigApplied, status)
			// net.Pipe cannot complete the final Committed write without a reader.
			client.Close()
			if err := <-done; err == nil || service.managed.get(identity.ClientID) != nil {
				t.Fatalf("failed commit did not retire the rollout: %v", err)
			}
			_, expired := service.clientRegistry.Sweep(suspendedAt.Add(session.RecoveryWindow), controlHeartbeatTimeout)
			if (resumeID != "") != (len(expired) == 1) || service.clientRegistry.SnapshotStats() != (session.Stats{}) {
				t.Fatalf("wrong session retention after lost commit: %d expired, %+v remain", len(expired), service.clientRegistry.SnapshotStats())
			}
		})
	}
}

func validTestClientIdentification() protocol.ClientIdentification {
	return protocol.ClientIdentification{
		Product:  protocol.ProductClient,
		Version:  "v0.0.1",
		OS:       protocol.OperatingSystemDarwin,
		Arch:     protocol.ArchitectureARM64,
		Hostname: "test-client",
	}
}
