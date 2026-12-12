package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/session"
)

type testManagedExchange struct {
	writer     *control.Writer
	activation protocol.ManagedConfigActivate
	applied    bool
}

func (exchange *testManagedExchange) prepare(
	context.Context,
	protocol.ManagedConfigPrepare,
	protocol.ManagedConfigStatus,
) error {
	return nil
}

func (exchange *testManagedExchange) activate(
	_ context.Context,
	activation protocol.ManagedConfigActivate,
) error {
	exchange.activation = activation
	if exchange.applied {
		return nil
	}
	return errors.New("activation failed")
}

func (exchange *testManagedExchange) controlWriter() *control.Writer {
	return exchange.writer
}

func TestManagedRolloutReusesContentAcrossRevisions(t *testing.T) {
	ctx := t.Context()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	registry := proxyregistry.New(ctx, logging.New("test"), "127.0.0.1", broker, true,
		config.DefaultServer().Proxies.HTTP.HTTPConfig)
	defer registry.Close()
	service := &Service{proxyRegistry: registry}
	var output bytes.Buffer
	writer := control.NewWriter(&output)
	auth := authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed-client"}
	registry.AttachAuthenticated(auth.ClientID, "session", writer, auth, 0)
	registry.Activate(auth.ClientID, "session")
	exchange := &testManagedExchange{writer: writer, applied: true}

	// Change the backend, restore it, then bump only the revision.
	for index, port := range []uint16{8080, 9090, 8080, 8080} {
		revision := uint64(index + 1)
		preparation, declarations, err := managedConfigurationPayload(config.ManagedClientConfig{
			Configuration: config.ManagedConfiguration{
				Revision: revision,
				Proxies: []config.ProxyConfig{{
					Name: "web", Type: protocol.ProxyTypeHTTP,
					Local: config.EndpointConfig{IP: "127.0.0.1", Port: port},
					Public: config.ProxyPublicConfig{
						Domain:  "app.example.com",
						Schemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP},
					},
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.applyManagedGeneration(
			ctx, auth.ClientID, "session", preparation, declarations, auth, exchange, true,
		); err != nil {
			t.Fatalf("revision %d: %v", revision, err)
		}
		envelope, err := protocol.ReadControl(&output)
		if err != nil {
			t.Fatal(err)
		}
		var status protocol.ManagedConfigStatus
		if err := protocol.DecodePayload(envelope, &status); err != nil {
			t.Fatal(err)
		}
		if envelope.Type != protocol.MessageManagedConfigCommitted || status.Revision != revision ||
			status.Digest != preparation.Digest || !registry.Active(auth.ClientID, "session") {
			t.Fatalf("revision %d did not commit on the current session", revision)
		}
	}
}

func TestManagedConfigurationRolloutCompletesOnActiveSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverConnection, clientConnection := net.Pipe()
	defer clientConnection.Close()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	service := &Service{
		logger:         logging.New("test"),
		clientRegistry: session.NewRegistry(),
		linkBroker:     broker,
		managed:        newManagedCoordinator(),
	}
	service.proxyRegistry = proxyregistry.New(
		ctx,
		logging.New("test"),
		"127.0.0.1",
		broker,
		false,
		config.DefaultServer().Proxies.HTTP.HTTPConfig,
	)
	defer service.proxyRegistry.Close()
	writer := control.NewWriter(serverConnection)
	service.proxyRegistry.AttachAuthenticated(
		"managed-client",
		"session-one",
		writer,
		authentication.Context{
			Mode:     authentication.ModeManaged,
			ClientID: "managed-client",
		},
		0,
	)
	service.managed.register("managed-client", newManagedSession(
		"session-one", serverConnection, writer,
		authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed-client"},
	))
	defer service.unregisterManagedSession("managed-client", "session-one")

	controlErrors := make(chan error, 1)
	go func() {
		_, err := service.serveControlMessages(serverConnection, &controlSession{
			clientID: "managed-client", sessionID: "session-one", logger: logging.New("test"), writer: writer,
			capabilities:   []protocol.Capability{protocol.CapabilityJSONControl},
			authentication: authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed-client"},
		}, false, nil)
		controlErrors <- err
	}()
	clientErrors := make(chan error, 1)
	go func() {
		envelope, err := protocol.ReadControl(clientConnection)
		if err != nil {
			clientErrors <- err
			return
		}
		var preparation protocol.ManagedConfigPrepare
		if envelope.Type != protocol.MessageManagedConfigPrepare {
			clientErrors <- fmt.Errorf("unexpected message %s", envelope.Type)
			return
		}
		if err := protocol.DecodePayload(envelope, &preparation); err != nil {
			clientErrors <- err
			return
		}
		status := protocol.ManagedConfigStatus{
			Revision: preparation.Revision,
			Digest:   preparation.Digest,
		}
		if err := protocol.WriteControl(
			clientConnection,
			protocol.MessageManagedConfigPrepared,
			status,
		); err != nil {
			clientErrors <- err
			return
		}
		envelope, err = protocol.ReadControl(clientConnection)
		if err != nil {
			clientErrors <- err
			return
		}
		if envelope.Type != protocol.MessageManagedConfigActivate {
			clientErrors <- fmt.Errorf("unexpected message %s", envelope.Type)
			return
		}
		if err := protocol.WriteControl(clientConnection, protocol.MessageManagedConfigApplied, status); err != nil {
			clientErrors <- err
			return
		}
		clientErrors <- expectManagedStatus(clientConnection, protocol.MessageManagedConfigCommitted, status)
	}()

	err := service.rolloutManagedConfiguration(
		ctx,
		"managed-client",
		service.managed.get("managed-client"),
		config.ManagedClientConfig{
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client"},
			Configuration: config.ManagedConfiguration{
				Revision: 2,
				Proxies:  []config.ProxyConfig{},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-clientErrors; err != nil {
		t.Fatal(err)
	}
	clientConnection.Close()
	<-controlErrors
}

func TestManagedConfigurationRolloutRejectsMismatchedPreparedStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverConnection, clientConnection := net.Pipe()
	defer clientConnection.Close()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	service := &Service{
		logger:         logging.New("test"),
		clientRegistry: session.NewRegistry(),
		linkBroker:     broker,
		managed:        newManagedCoordinator(),
	}
	service.proxyRegistry = proxyregistry.New(
		ctx,
		logging.New("test"),
		"127.0.0.1",
		broker,
		false,
		config.DefaultServer().Proxies.HTTP.HTTPConfig,
	)
	defer service.proxyRegistry.Close()
	writer := control.NewWriter(serverConnection)
	service.proxyRegistry.AttachAuthenticated(
		"managed-client",
		"session-one",
		writer,
		authentication.Context{
			Mode:     authentication.ModeManaged,
			ClientID: "managed-client",
		},
		0,
	)
	service.managed.register("managed-client", newManagedSession(
		"session-one", serverConnection, writer,
		authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed-client"},
	))
	defer service.unregisterManagedSession("managed-client", "session-one")

	controlErrors := make(chan error, 1)
	go func() {
		_, err := service.serveControlMessages(serverConnection, &controlSession{
			clientID: "managed-client", sessionID: "session-one", logger: logging.New("test"), writer: writer,
			capabilities:   []protocol.Capability{protocol.CapabilityJSONControl},
			authentication: authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed-client"},
		}, false, nil)
		controlErrors <- err
	}()
	clientErrors := make(chan error, 1)
	go func() {
		envelope, err := protocol.ReadControl(clientConnection)
		if err != nil {
			clientErrors <- err
			return
		}
		var preparation protocol.ManagedConfigPrepare
		if err := protocol.DecodePayload(envelope, &preparation); err != nil {
			clientErrors <- err
			return
		}
		clientErrors <- protocol.WriteControl(
			clientConnection,
			protocol.MessageManagedConfigPrepared,
			protocol.ManagedConfigStatus{
				Revision: preparation.Revision + 1,
				Digest:   preparation.Digest,
			},
		)
	}()

	err := service.rolloutManagedConfiguration(
		ctx,
		"managed-client",
		service.managed.get("managed-client"),
		config.ManagedClientConfig{
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client"},
			Configuration: config.ManagedConfiguration{
				Revision: 2,
			},
		},
	)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected mismatched prepared status rejection, got %v", err)
	}
	if err := <-clientErrors; err != nil {
		t.Fatal(err)
	}
	clientConnection.Close()
	<-controlErrors
}

func TestManagedRolloutSkipsReplacedSession(t *testing.T) {
	service := &Service{managed: newManagedCoordinator()}
	previous := &managedSession{sessionID: "previous"}
	replacement := &managedSession{sessionID: "replacement"}
	service.managed.register("client", previous)
	service.managed.register("client", replacement)
	if err := service.rolloutManagedConfiguration(t.Context(), "client", previous, config.ManagedClientConfig{}); err != nil {
		t.Fatal(err)
	}
	if service.managed.get("client") != replacement {
		t.Fatal("stale rollout replaced current session")
	}
}

func TestManagedConfigurationActivationFailurePreservesForwardGeneration(t *testing.T) {
	testManagedFailedGenerationPreservesForward(t, false)
}

func TestManagedProxyPreparationFailureAfterAppliedPreservesForwardGeneration(t *testing.T) {
	testManagedFailedGenerationPreservesForward(t, true)
}

func testManagedFailedGenerationPreservesForward(t *testing.T, applied bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	forwardRegistry := forwardregistry.New(
		broker,
		func(authentication.Context, protocol.ForwardDeclaration) (bool, bool) {
			return true, true
		},
		config.DefaultUDPConfig,
		func(string, string) bool { return true },
	)
	defer forwardRegistry.Close()
	proxyRegistry := proxyregistry.New(
		ctx,
		logging.New("test"),
		"127.0.0.1",
		broker,
		false,
		config.DefaultServer().Proxies.HTTP.HTTPConfig,
	)
	defer proxyRegistry.Close()
	var controlOutput bytes.Buffer
	writer := control.NewWriter(&controlOutput)
	authenticationContext := authentication.Context{
		Mode: authentication.ModeManaged, ClientID: "managed-client",
	}
	proxyRegistry.AttachAuthenticated(
		"managed-client", "session-one", writer, authenticationContext, 0,
	)
	oldDeclaration := protocol.ForwardDeclaration{
		Name: "database", Type: protocol.ForwardTypeTCP,
		TargetIP: "127.0.0.1", TargetPort: 5432,
	}
	oldResults, forwardError := forwardRegistry.Sync(
		"managed-client", "session-one", writer, authenticationContext, 10,
		[]protocol.ForwardDeclaration{oldDeclaration},
	)
	if forwardError != nil {
		t.Fatal(forwardError)
	}
	exchange := &testManagedExchange{writer: writer, applied: applied}
	proxies := []protocol.ProxyDeclaration{}
	expectedError := "activation failed"
	if applied {
		occupied, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer occupied.Close()
		proxies = append(proxies, protocol.ProxyDeclaration{Name: "occupied", Type: protocol.ProxyTypeTCP, RemotePort: uint16(occupied.Addr().(*net.TCPAddr).Port)})
		expectedError = "apply managed proxy configuration"
	}
	service := &Service{proxyRegistry: proxyRegistry, forwardRegistry: forwardRegistry}
	proxyRegistry.Activate("managed-client", "session-one")
	err := service.applyManagedGeneration(
		ctx,
		"managed-client",
		"session-one",
		protocol.ManagedConfigPrepare{Revision: 2, Digest: "candidate"},
		protocol.SyncConfiguration{
			Revision: 2,
			Proxies:  proxies,
			Forwards: []protocol.ForwardDeclaration{{
				Name: "database", Type: protocol.ForwardTypeTCP,
				TargetIP: "127.0.0.1", TargetPort: 6432,
			}},
		},
		authenticationContext,
		exchange,
		true,
	)
	if err == nil || !strings.Contains(err.Error(), expectedError) {
		t.Fatalf("activation failure = %v", err)
	}
	proxyRegistry.Activate("managed-client", "session-one")
	if proxyRegistry.Active("managed-client", "session-one") {
		t.Fatal("heartbeat reopened visitor admission after failed rollout")
	}
	oldOffer := forwardRegistry.Offer(
		"managed-client",
		"session-one",
		protocol.RequestForwardLink{
			RequestID: "old", Name: oldDeclaration.Name, Type: oldDeclaration.Type,
			BindingID: oldResults[0].BindingID,
		},
	)
	if oldOffer.Error != nil {
		t.Fatalf("old Forward generation was not preserved: %+v", oldOffer.Error)
	}
	if len(exchange.activation.Forwards) != 1 {
		t.Fatalf("candidate Forward results = %+v", exchange.activation.Forwards)
	}
	candidateOffer := forwardRegistry.Offer(
		"managed-client",
		"session-one",
		protocol.RequestForwardLink{
			RequestID: "candidate", Name: oldDeclaration.Name, Type: oldDeclaration.Type,
			BindingID: exchange.activation.Forwards[0].BindingID,
		},
	)
	if candidateOffer.Error == nil {
		t.Fatal("failed candidate Forward generation was published")
	}
}

func TestManagedConfigurationRevisionMustIncrease(t *testing.T) {
	token := "managed-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.ManagedClients = map[string]config.ManagedClientConfig{
		"managed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client", Token: token},
			Configuration: config.ManagedConfiguration{
				Revision: 2,
				Proxies:  []config.ProxyConfig{},
			},
		},
	}
	candidate := current
	candidate.ManagedClients = map[string]config.ManagedClientConfig{
		"managed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client", Token: token},
			Configuration: config.ManagedConfiguration{
				Revision: 2,
				Proxies: []config.ProxyConfig{{
					Name:   "ssh",
					Type:   "tcp",
					Local:  config.EndpointConfig{IP: "127.0.0.1", Port: 22},
					Public: config.ProxyPublicConfig{Port: 22022},
				}},
			},
		},
	}
	if err := validateManagedRevisionTransitions(current, candidate); err == nil {
		t.Fatal("managed configuration changed without increasing revision")
	}
}
