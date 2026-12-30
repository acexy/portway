package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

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

func setupManagedGeneration(t *testing.T, service *Service, revision uint64) authentication.Context {
	t.Helper()
	auth := authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed-client"}
	snapshot, err := authentication.NewSnapshot([]authentication.Record{{Context: auth}})
	if err != nil {
		t.Fatal(err)
	}
	service.authenticationStore = authentication.NewStore(snapshot)
	service.configuration = newConfigurationManager(config.ServerConfig{ManagedClients: map[string]config.ManagedClientConfig{
		auth.ClientID: {Configuration: config.ManagedConfiguration{Revision: revision}},
	}})
	return service.authenticationStore.Load().Contexts()[0]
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
	auth := setupManagedGeneration(t, service, 1)
	registry.AttachAuthenticated(auth.ClientID, "session", writer, auth, 0)
	registry.Activate(auth.ClientID, "session")
	exchange := &testManagedExchange{writer: writer, applied: true}

	// Change the backend, restore it, then bump only the revision.
	for index, port := range []uint16{8080, 9090, 8080, 8080} {
		revision := uint64(index + 1)
		desired := config.ManagedClientConfig{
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
		}
		candidate := config.ServerConfig{ManagedClients: map[string]config.ManagedClientConfig{auth.ClientID: desired}}
		service.configuration.publish(candidate, indexForwardPolicy(candidate))
		preparation, declarations, err := managedConfigurationPayload(desired)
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

func TestManagedInitializationCommitsAfterRestrictionOnlyReload(t *testing.T) {
	ctx := t.Context()
	token, err := config.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	const clientID, sessionID = "managed-client", "session"
	managed := config.ManagedClientConfig{
		Authentication: config.ClientAuthenticationConfig{ClientID: clientID, Token: token},
		Configuration: config.ManagedConfiguration{
			Revision: 1,
			Forwards: []config.ForwardConfig{{
				Name: "database", Type: protocol.ForwardTypeTCP,
				Listen: config.EndpointConfig{IP: "127.0.0.1", Port: 15432},
				Target: config.EndpointConfig{IP: "127.0.0.1", Port: 5432},
			}},
		},
	}
	configuration := config.DefaultServer()
	configuration.Forwards = loopbackForwardPolicy()
	configuration.ManagedClients = map[string]config.ManagedClientConfig{clientID: managed}
	snapshot, err := config.BuildAuthenticationSnapshot(configuration)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(logging.New("test"), configuration)
	service.authenticationStore = authentication.NewStore(snapshot)
	identity := service.authenticationStore.Load().Contexts()[0]
	broker := link.NewBroker(ctx)
	defer broker.Close()
	service.proxyRegistry = proxyregistry.New(ctx, service.logger, "127.0.0.1", broker, false, configuration.Proxies.HTTP.HTTPConfig)
	defer service.proxyRegistry.Close()
	service.forwardRegistry = forwardregistry.New(broker, service.forwardPolicy, config.DefaultUDPConfig, service.clientRegistry.Active)
	defer service.forwardRegistry.Close()

	server, client := net.Pipe()
	defer server.Close()
	var initialization sync.WaitGroup
	defer service.unregisterManagedSession(clientID, sessionID)
	defer initialization.Wait()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	current := &controlSession{
		clientID: clientID, sessionID: sessionID, authentication: identity,
		writer:       control.NewInitializingWriter(server, service.logger),
		capabilities: []protocol.Capability{protocol.CapabilityJSONControl, protocol.CapabilityTCPForward},
	}
	_, _, _, rejection := service.clientRegistry.RegisterAuthenticated(clientID, "", sessionID, server, time.Now(), identity)
	if rejection != nil {
		t.Fatal(rejection)
	}
	service.proxyRegistry.AttachAuthenticated(clientID, sessionID, current.writer, identity, 0)
	var initializeError error
	initialization.Go(func() {
		initializeError = service.initializeManagedSession(ctx, server, current)
	})

	read := func(kind protocol.MessageType, payload any) {
		t.Helper()
		envelope, err := protocol.ReadControl(client)
		if err != nil || envelope.Type != kind {
			t.Fatalf("expected %s, got %s: %v", kind, envelope.Type, err)
		}
		if err := protocol.DecodePayload(envelope, payload); err != nil {
			t.Fatal(err)
		}
	}
	var preparation protocol.ManagedConfigPrepare
	read(protocol.MessageManagedConfigPrepare, &preparation)
	status := protocol.ManagedConfigStatus{Revision: preparation.Revision, Digest: preparation.Digest}
	if err := protocol.WriteControl(client, protocol.MessageManagedConfigPrepared, status); err != nil {
		t.Fatal(err)
	}
	var activation protocol.ManagedConfigActivate
	read(protocol.MessageManagedConfigActivate, &activation)
	if len(activation.Forwards) != 1 || !activation.Forwards[0].Active {
		t.Fatal("expected one active Forward")
	}

	// Hold Applied until the new policy has been published. The target remains allowed.
	managed.Restrictions.Forwards.Rules = []config.ForwardIPRule{{
		CIDR: "127.0.0.1/32", TCP: config.PortList{{Start: 5432, End: 5432}},
	}}
	candidate := configuration
	candidate.ManagedClients = map[string]config.ManagedClientConfig{clientID: managed}
	if err := service.applyConfigurationCandidate(ctx, candidate); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteControl(client, protocol.MessageManagedConfigApplied, status); err != nil {
		t.Fatal(err)
	}
	if err := expectManagedStatus(client, protocol.MessageManagedConfigCommitted, status); err != nil {
		t.Fatal(err)
	}
	initialization.Wait()
	if initializeError != nil || !service.clientRegistry.Active(clientID, sessionID) ||
		service.forwardRegistry.SnapshotStats().ActiveBindings != 1 {
		t.Fatalf("initialization did not activate the original Forward: %v", initializeError)
	}
	other := protocol.ForwardDeclaration{Type: protocol.ForwardTypeTCP, TargetIP: "127.0.0.1", TargetPort: 5433}
	if configured, _ := service.forwardPolicy(identity, other); configured {
		t.Fatal("initialization lost the reloaded restriction")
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
	auth := setupManagedGeneration(t, service, 2)
	service.proxyRegistry.AttachAuthenticated("managed-client", "session-one", writer, auth, 0)
	service.managed.register("managed-client", newManagedSession("session-one", serverConnection, writer, auth))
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

func TestManagedStatusRequiresCurrentStep(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	current := newManagedSession("session", server, control.NewWriter(server), authentication.Context{})
	coordinator := newManagedCoordinator()
	coordinator.register("client", current)
	defer coordinator.unregister("client", current.sessionID)

	preparation, _, err := managedConfigurationPayload(config.ManagedClientConfig{
		Configuration: config.ManagedConfiguration{Revision: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	status := protocol.ManagedConfigStatus{Revision: preparation.Revision, Digest: preparation.Digest}
	if coordinator.publish("client", current.sessionID, protocol.MessageManagedConfigPrepared, status) {
		t.Error("accepted a reply while idle")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- (onlineManagedExchange{session: current}).prepare(ctx, preparation, status)
	}()
	if envelope, err := protocol.ReadControl(client); err != nil || envelope.Type != protocol.MessageManagedConfigPrepare {
		t.Fatalf("expected Prepare, got %v, %v", envelope.Type, err)
	}
	if coordinator.publish("client", current.sessionID, protocol.MessageManagedConfigApplied, status) {
		t.Error("queued Applied before Activate")
	}
	mismatched := status
	mismatched.Revision++
	if !coordinator.publish("client", current.sessionID, protocol.MessageManagedConfigPrepared, mismatched) {
		t.Fatal("Prepared was not delivered to its waiting owner")
	}
	if err := <-result; err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched Prepared returned %v", err)
	}
	if coordinator.publish("client", current.sessionID, protocol.MessageManagedConfigPrepared, status) {
		t.Error("accepted a second reply after consuming the first")
	}
}

func TestManagedRolloutCancellationInterruptsBlockedWrite(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	service := &Service{managed: newManagedCoordinator()}
	auth := setupManagedGeneration(t, service, 2)
	current := newManagedSession("session", server, control.NewWriter(server), auth)
	service.managed.register(auth.ClientID, current)
	defer service.managed.unregister(auth.ClientID, current.sessionID)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- service.rolloutManagedConfiguration(
			ctx, auth.ClientID, current, config.ManagedClientConfig{Configuration: config.ManagedConfiguration{Revision: 2}},
		)
	}()
	// Reading just one byte leaves the rest of Prepare blocked in net.Pipe.
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if err == nil || current.pending.Load() != nil {
			t.Fatal("canceled rollout succeeded or retained an outstanding reply")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("rollout was still blocked in Write after cancellation")
	}
}

func TestManagedRolloutSkipsReplacedSession(t *testing.T) {
	service := &Service{managed: newManagedCoordinator()}
	previous := newManagedSession("previous", nil, nil, authentication.Context{})
	replacement := newManagedSession("replacement", nil, nil, authentication.Context{})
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

func TestManagedRolloutRejectsNewUnnegotiatedForward(t *testing.T) {
	service := NewService(logging.New("test"), config.DefaultServer())
	current := newManagedSession("session", nil, nil, authentication.Context{Mode: authentication.ModeManaged, ClientID: "managed"})
	current.capabilities = []protocol.Capability{protocol.CapabilityTCPForward}
	service.managed.register("managed", current)
	configuration := config.ManagedClientConfig{Configuration: config.ManagedConfiguration{
		Revision: 2, Forwards: []config.ForwardConfig{{Name: "dns", Type: protocol.ForwardTypeUDP}},
	}}
	err := service.rolloutManagedConfiguration(t.Context(), "managed", current, configuration)
	if err == nil || !strings.Contains(err.Error(), "capability negotiation") {
		t.Fatalf("unnegotiated Forward: %v", err)
	}
}
func TestManagedSupersededRolloutReleasesWaitingWorker(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	service := NewService(logging.New("test"), config.DefaultServer())
	auth := setupManagedGeneration(t, service, 2)
	session := newManagedSession("session", server, control.NewWriter(server), auth)
	service.managed.register(auth.ClientID, session)
	session.effectiveRevision.Store(1)
	candidate := service.configuration.snapshot()
	clients := []string{auth.ClientID}
	if service.rolloutManagedConfigurations(t.Context(), clients, candidate) != 1 {
		t.Fatal("rollout did not start")
	}
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if envelope, err := protocol.ReadControl(client); err != nil || envelope.Type != protocol.MessageManagedConfigPrepare {
		t.Fatalf("expected Prepare, got %v, %v", envelope.Type, err)
	}
	next := config.ServerConfig{ManagedClients: map[string]config.ManagedClientConfig{
		auth.ClientID: {Configuration: config.ManagedConfiguration{Revision: 3}},
	}}
	service.configuration.publish(next, indexForwardPolicy(next))
	if service.rolloutManagedConfigurations(t.Context(), clients, next) != 0 {
		t.Fatal("started a second concurrent rollout")
	}
	done := make(chan struct{})
	go func() { service.rollouts.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("obsolete rollout still waiting for Prepared")
	}
	if session.effectiveRevision.Load() != 1 || service.managed.get(auth.ClientID) != nil {
		t.Fatal("superseded session remained active")
	}
}

func TestManagedCommitRejectsSupersededRevision(t *testing.T) {
	broker := link.NewBroker(t.Context())
	defer broker.Close()
	registry := proxyregistry.New(t.Context(), logging.New("test"), "127.0.0.1", broker, false,
		config.DefaultServer().Proxies.HTTP.HTTPConfig)
	defer registry.Close()
	service := &Service{proxyRegistry: registry}
	auth := setupManagedGeneration(t, service, 3)
	var output bytes.Buffer
	writer := control.NewWriter(&output)
	registry.AttachAuthenticated(auth.ClientID, "session", writer, auth, 0)
	preparation, declarations, err := managedConfigurationPayload(config.ManagedClientConfig{
		Configuration: config.ManagedConfiguration{Revision: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = service.applyManagedGeneration(t.Context(), auth.ClientID, "session", preparation, declarations,
		auth, &testManagedExchange{writer: writer, applied: true}, true)
	if !errors.Is(err, errManagedDesiredChanged) || output.Len() != 0 {
		t.Fatalf("obsolete generation: err=%v, committed bytes=%d", err, output.Len())
	}
}
