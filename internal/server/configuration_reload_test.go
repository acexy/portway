package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	toolkitlogger "github.com/acexy/golang-toolkit/logger"
	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/session"
	"github.com/sirupsen/logrus"
)

func TestApplyConfigurationCandidateReplacesAuthenticationSnapshot(t *testing.T) {
	originalToken := "original-shared-token-with-at-least-32-random-bytes"
	replacementToken := "replacement-shared-token-with-at-least-32-random-bytes"
	original := config.DefaultServer()
	original.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: originalToken}
	replacement := original
	replacement.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: replacementToken}

	snapshot, err := config.BuildAuthenticationSnapshot(original)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(original),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
	}
	if err := service.applyConfigurationCandidate(t.Context(), replacement); err != nil {
		t.Fatal(err)
	}
	selector := authentication.Selector(replacementToken)
	record, exists := service.authenticationStore.Resolve(selector[:])
	if !exists || record.Context.Mode != authentication.ModeShared {
		t.Fatal("replacement authentication snapshot was not published")
	}
	oldSelector := authentication.Selector(originalToken)
	if _, exists := service.authenticationStore.Resolve(oldSelector[:]); exists {
		t.Fatal("previous authentication snapshot remained active")
	}
}

func TestApplyConfigurationCandidateReusesGeneratedTokenWhenSourceOmitsIt(t *testing.T) {
	generatedToken := "generated-shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: generatedToken}
	current.SharedTokenGenerated = true
	candidate := config.DefaultServer()
	candidate.Authentication.Shared.Enabled = true
	candidate.SourceDigest = "next-source-generation"

	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	store := authentication.NewStore(snapshot)
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: store,
	}
	selector := authentication.Selector(generatedToken)
	previous, exists := store.Resolve(selector[:])
	if !exists {
		t.Fatal("generated authentication record is unavailable")
	}

	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatal(err)
	}
	updated, exists := store.Resolve(selector[:])
	if !exists {
		t.Fatal("generated Token was replaced during an unchanged reload")
	}
	if updated.Context != previous.Context {
		t.Fatal("generated Token authentication generation changed during reload")
	}
	candidate.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: generatedToken}
	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatal(err)
	}
	if service.configuration.snapshot().SharedTokenGenerated || !store.IsCurrent(previous.Context) {
		t.Fatal("writing the generated credential to the file should only change its source")
	}
}

func TestAuthenticationChangeScope(t *testing.T) {
	sharedToken := "shared-token-with-at-least-32-random-bytes"
	governedToken := "governed-token-with-at-least-32-random-bytes"
	managedToken := "managed-token-with-at-least-32-random-bytes"
	base := func() config.ServerConfig {
		configuration := config.DefaultServer()
		configuration.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: sharedToken}
		configuration.GovernedClients = map[string]config.GovernedClientConfig{
			"governed": {Authentication: config.ClientAuthenticationConfig{ClientID: "governed", Token: governedToken}},
		}
		configuration.ManagedClients = map[string]config.ManagedClientConfig{
			"managed": {
				Authentication: config.ClientAuthenticationConfig{ClientID: "managed", Token: managedToken},
				Configuration:  config.ManagedConfiguration{Revision: 1},
			},
		}
		return configuration
	}
	testCases := []struct {
		name               string
		change             func(*config.ServerConfig)
		wantMode           authentication.Mode
		wantID             string
		credentialsChanged bool
	}{
		{name: "equivalent records"},
		{name: "governed permission", wantMode: authentication.ModeGoverned, wantID: "governed", change: func(configuration *config.ServerConfig) {
			record := configuration.GovernedClients["governed"]
			record.Permissions.Proxies.Limits.MaxTotal = 1
			configuration.GovernedClients["governed"] = record
		}},
		{name: "managed rollout", change: func(configuration *config.ServerConfig) {
			record := configuration.ManagedClients["managed"]
			record.Configuration.Revision++
			configuration.ManagedClients["managed"] = record
		}},
		{name: "mode migration", credentialsChanged: true, wantMode: authentication.ModeGoverned, wantID: "governed", change: func(configuration *config.ServerConfig) {
			record := configuration.GovernedClients["governed"]
			delete(configuration.GovernedClients, "governed")
			configuration.ManagedClients["governed"] = config.ManagedClientConfig{
				Authentication: record.Authentication, Configuration: config.ManagedConfiguration{Revision: 1},
			}
		}},
		{name: "Shared", credentialsChanged: true, wantMode: authentication.ModeShared, change: func(configuration *config.ServerConfig) {
			replacement := "replacement-shared-token-with-at-least-32-random-bytes"
			configuration.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: replacement}
		}},
		{name: "Governed", credentialsChanged: true, wantMode: authentication.ModeGoverned, wantID: "governed", change: func(configuration *config.ServerConfig) {
			record := configuration.GovernedClients["governed"]
			record.Authentication.Token = "replacement-governed-token-with-at-least-32-random-bytes"
			configuration.GovernedClients["governed"] = record
		}},
		{name: "Managed", credentialsChanged: true, wantMode: authentication.ModeManaged, wantID: "managed", change: func(configuration *config.ServerConfig) {
			record := configuration.ManagedClients["managed"]
			record.Authentication.Token = "replacement-managed-token-with-at-least-32-random-bytes"
			configuration.ManagedClients["managed"] = record
		}},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			current := base()
			candidate := base()
			if testCase.change != nil {
				testCase.change(&candidate)
			}
			if changed := authenticationTokensChanged(current, candidate); changed != testCase.credentialsChanged {
				t.Fatalf("credentials changed = %t, want %t", changed, testCase.credentialsChanged)
			}
			currentSnapshot, err := config.BuildAuthenticationSnapshot(current)
			if err != nil {
				t.Fatal(err)
			}
			candidateSnapshot, err := config.BuildAuthenticationSnapshot(candidate)
			if err != nil {
				t.Fatal(err)
			}
			store := authentication.NewStore(currentSnapshot)
			revoked := revokedAuthenticationContexts(store.Load().Contexts(), candidateSnapshot, current, candidate)
			if testCase.wantMode == "" {
				if len(revoked) != 0 {
					t.Fatalf("unexpected revocation of %d records", len(revoked))
				}
			} else if len(revoked) != 1 || revoked[0].Mode != testCase.wantMode || revoked[0].ClientID != testCase.wantID {
				t.Fatalf("expected only %s %q to be revoked", testCase.wantMode, testCase.wantID)
			}
		})
	}
}

func TestApplyConfigurationCandidateTokenChangeRevokesOnlyAffectedRecord(t *testing.T) {
	sharedToken := "shared-token-with-at-least-32-random-bytes"
	governedToken := "governed-token-with-at-least-32-random-bytes"
	replacementGovernedToken := "replacement-governed-token-with-at-least-32-random-bytes"
	managedToken := "managed-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: sharedToken}
	current.GovernedClients = map[string]config.GovernedClientConfig{
		"governed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "governed-client", Token: governedToken},
		},
	}
	current.ManagedClients = map[string]config.ManagedClientConfig{
		"managed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client", Token: managedToken},
			Configuration: config.ManagedConfiguration{
				Revision: 1,
			},
		},
	}
	candidate := current
	candidate.GovernedClients = map[string]config.GovernedClientConfig{
		"governed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "governed-client", Token: replacementGovernedToken},
		},
	}

	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	store := authentication.NewStore(snapshot)
	registry := session.NewRegistry()
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      registry,
		authenticationStore: store,
		managed:             newManagedCoordinator(),
	}

	type registeredSession struct {
		clientID  string
		token     string
		sessionID string
		server    net.Conn
		client    net.Conn
		context   authentication.Context
	}
	sessions := []registeredSession{
		{clientID: "shared-instance", token: sharedToken, sessionID: "shared-session"},
		{clientID: "governed-client", token: governedToken, sessionID: "governed-session"},
		{clientID: "managed-client", token: managedToken, sessionID: "managed-session"},
	}
	for index := range sessions {
		selector := authentication.Selector(sessions[index].token)
		record, exists := store.Resolve(selector[:])
		if !exists {
			t.Fatalf("authentication record for %s is unavailable", sessions[index].clientID)
		}
		sessions[index].context = record.Context
		sessions[index].server, sessions[index].client = net.Pipe()
		_, _, _, registrationError := registry.RegisterAuthenticated(
			sessions[index].clientID,
			"",
			sessions[index].sessionID,
			sessions[index].server,
			time.Now(),
			record.Context,
		)
		if registrationError != nil {
			t.Fatalf("register %s: %v", sessions[index].clientID, registrationError)
		}
		if !registry.Activate(
			sessions[index].clientID,
			sessions[index].sessionID,
			time.Now(),
		) {
			t.Fatalf("activate %s", sessions[index].clientID)
		}
		defer sessions[index].server.Close()
		defer sessions[index].client.Close()
	}
	registry.Disconnect("managed-client", "managed-session", time.Now())

	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatal(err)
	}
	if stats := registry.SnapshotStats(); stats != (session.Stats{Active: 1, Suspended: 1}) {
		t.Fatalf("unaffected sessions were not preserved after Token reload: %+v", stats)
	}
	for _, registered := range sessions {
		if registered.clientID == "governed-client" {
			if store.IsCurrent(registered.context) {
				t.Fatal("changed Governed authentication context remained current")
			}
			if accepted := serverTestHeartbeatAccepted(
				registry, registered.clientID, registered.sessionID, 1, time.Now(),
			); accepted {
				t.Fatal("changed Governed session remained registered")
			}
			if err := registered.client.SetReadDeadline(time.Now().Add(time.Second)); err == nil {
				if _, err := registered.client.Read(make([]byte, 1)); err == nil {
					t.Fatal("changed Governed control connection remained open")
				}
			}
			continue
		}
		if !store.IsCurrent(registered.context) {
			t.Fatalf("unaffected authentication context for %s was rotated", registered.clientID)
		}
	}
	if !serverTestHeartbeatAccepted(registry, "shared-instance", "shared-session", 1, time.Now()) {
		t.Fatal("unaffected Shared session was revoked")
	}
	replacementSelector := authentication.Selector(replacementGovernedToken)
	if _, exists := store.Resolve(replacementSelector[:]); !exists {
		t.Fatal("replacement Token was not published")
	}
}

func TestReloadReservesIndependentClientIDsWithoutRotatingShared(t *testing.T) {
	current := config.DefaultServer()
	sharedToken := "shared-credential-for-client-ownership-test"
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: sharedToken}
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(logging.New("test"), current)
	service.authenticationStore = authentication.NewStore(snapshot)
	shared := service.authenticationStore.Load().Contexts()[0]
	registry := service.clientRegistry
	peers := make(map[string]net.Conn)
	for _, id := range []string{"governed", "managed", "unrelated"} {
		server, peer := net.Pipe()
		defer server.Close()
		defer peer.Close()
		if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		peers[id] = peer
		_, _, _, rejection := registry.RegisterAuthenticated(id, "", id+"-session", server, time.Now(), shared)
		if rejection != nil || !registry.Activate(id, id+"-session", time.Now()) {
			t.Fatalf("could not establish Shared session for %s", id)
		}
	}
	registry.Disconnect("managed", "managed-session", time.Now())
	candidate := current
	candidate.GovernedClients = map[string]config.GovernedClientConfig{
		"governed": {
			Authentication: config.ClientAuthenticationConfig{
				ClientID: "governed", Token: "governed-credential-for-client-ownership-test",
			},
		},
	}
	candidate.ManagedClients = map[string]config.ManagedClientConfig{
		"managed": {
			Authentication: config.ClientAuthenticationConfig{
				ClientID: "managed", Token: "managed-credential-for-client-ownership-test",
			},
			Configuration: config.ManagedConfiguration{Revision: 1},
		},
	}
	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatal(err)
	}
	published := service.authenticationStore.Load()
	if !published.AuthorizesClient(shared, "unrelated") || !registry.Active("unrelated", "unrelated-session") ||
		registry.SnapshotStats() != (session.Stats{Active: 1}) {
		t.Fatal("reload must retain only the unaffected Shared session with its original credential")
	}
	for _, id := range []string{"governed", "managed"} {
		if published.AuthorizesClient(shared, id) {
			t.Fatalf("Shared can still register reserved client ID %s", id)
		}
		if _, err := peers[id].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("control connection for %s was not closed: %v", id, err)
		}
	}
	if err := service.applyConfigurationCandidate(t.Context(), current); err != nil {
		t.Fatal(err)
	}
	if !service.authenticationStore.Load().AuthorizesClient(shared, "managed") || published.AuthorizesClient(shared, "managed") {
		t.Fatal("removing a reservation should release the name only in the new snapshot")
	}
}

func TestApplyConfigurationCandidateRevokesOnlyChangedGovernedSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	proxyPort := uint16(reserveTCPAddress(t).Port)
	sharedToken := "shared-token-with-at-least-32-random-bytes"
	governedToken := "governed-token-with-at-least-32-random-bytes"
	managedToken := "managed-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: sharedToken}
	current.GovernedClients = map[string]config.GovernedClientConfig{
		"governed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "governed-client", Token: governedToken},
			Permissions: config.GovernedPermissions{
				Proxies: config.GovernedProxyPermissions{
					TCP: config.PortList{}, Limits: config.DefaultProxyPermissionLimits(),
				},
				Forwards: config.GovernedForwardPermissions{Limits: config.DefaultForwardPermissionLimits()},
			},
		},
	}
	current.ManagedClients = map[string]config.ManagedClientConfig{
		"managed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client", Token: managedToken},
			Configuration: config.ManagedConfiguration{
				Revision: 1,
			},
		},
	}
	candidate := current
	candidate.GovernedClients = map[string]config.GovernedClientConfig{
		"governed-client": current.GovernedClients["governed-client"],
	}
	changedGoverned := candidate.GovernedClients["governed-client"]
	changedGoverned.Permissions.Proxies.Limits.MaxTotal = 1
	candidate.GovernedClients["governed-client"] = changedGoverned

	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	store := authentication.NewStore(snapshot)
	registry := session.NewRegistry()
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      registry,
		authenticationStore: store,
		linkBroker:          broker,
		managed:             newManagedCoordinator(),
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

	type registeredSession struct {
		clientID string
		token    string
		server   net.Conn
		client   net.Conn
	}
	sessions := []registeredSession{
		{clientID: "shared-instance", token: sharedToken},
		{clientID: "governed-client", token: governedToken},
		{clientID: "managed-client", token: managedToken},
	}
	for index := range sessions {
		selector := authentication.Selector(sessions[index].token)
		record, exists := store.Resolve(selector[:])
		if !exists {
			t.Fatalf("authentication record for %s is unavailable", sessions[index].clientID)
		}
		sessions[index].server, sessions[index].client = net.Pipe()
		_, _, _, registrationError := registry.RegisterAuthenticated(
			sessions[index].clientID,
			"",
			fmt.Sprintf("session-%d", index),
			sessions[index].server,
			time.Now(),
			record.Context,
		)
		if registrationError != nil {
			t.Fatalf("register %s: %v", sessions[index].clientID, registrationError)
		}
		if !registry.Activate(
			sessions[index].clientID,
			fmt.Sprintf("session-%d", index),
			time.Now(),
		) {
			t.Fatalf("activate %s", sessions[index].clientID)
		}
		service.proxyRegistry.AttachAuthenticated(
			sessions[index].clientID,
			fmt.Sprintf("session-%d", index),
			control.NewWriter(sessions[index].server),
			record.Context,
			0,
		)
		defer sessions[index].server.Close()
		defer sessions[index].client.Close()
	}
	result := service.proxyRegistry.Sync("governed-client", "session-1", proxyregistry.SyncRequest{
		Revision: 1,
		Proxies: []protocol.ProxyDeclaration{{
			Name:       "governed-proxy",
			Type:       protocol.ProxyTypeTCP,
			RemotePort: proxyPort,
		}},
	}, nil)
	if result.Status != proxyregistry.SyncStatusApplied {
		t.Fatalf("register governed proxy: %+v", result)
	}

	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatal(err)
	}
	if serverTestHeartbeatAccepted(registry, "governed-client", "session-1", 1, time.Now()) {
		t.Fatal("changed governed session remained registered")
	}
	if !serverTestHeartbeatAccepted(registry, "shared-instance", "session-0", 1, time.Now()) {
		t.Fatal("unrelated shared session was revoked")
	}
	if !serverTestHeartbeatAccepted(registry, "managed-client", "session-2", 1, time.Now()) {
		t.Fatal("unrelated managed session was revoked")
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		t.Fatalf("revoked governed listener was not released: %v", err)
	}
	listener.Close()
}

func TestApplyConfigurationCandidateUpdatesSourceDigestWithoutGeneration(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	current.SourceDigest = "old"
	current.Generation = 7
	candidate := current
	candidate.SourceDigest = "new"
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
	}
	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatal(err)
	}
	updated := service.configuration.snapshot()
	if updated.SourceDigest != "new" || updated.Generation != 7 {
		t.Fatalf("unexpected metadata-only update: %+v", updated)
	}
}

func TestApplyConfigurationCandidateHotReloadsForwardPolicy(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	current.Generation = 3
	current.Forwards = config.ForwardServerConfig{
		Enabled: true,
		Rules: []config.ForwardIPRule{{
			CIDR: "10.0.0.0/8",
			TCP:  config.PortList{{Start: 5000, End: 5999}},
		}},
	}
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger: logging.New("test"), configuration: newConfigurationManager(current),
		clientRegistry: session.NewRegistry(), authenticationStore: authentication.NewStore(snapshot),
		managed: newManagedCoordinator(),
	}
	candidate := current
	candidate.Forwards.Rules = []config.ForwardIPRule{{
		CIDR: "10.0.0.0/8",
		TCP:  config.PortList{{Start: 5000, End: 6999}},
	}}
	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatalf("hot reload Forward policy: %v", err)
	}
	updated := service.configuration.snapshot()
	if updated.Generation != 4 || !reflect.DeepEqual(updated.Forwards, candidate.Forwards) {
		t.Fatalf("Forward policy was not published: %+v", updated.Forwards)
	}
}

func TestApplyConfigurationCandidateRejectsInvalidForwardPolicyAtomically(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	current.Generation = 8
	current.Forwards = config.ForwardServerConfig{
		Enabled: true,
		Rules: []config.ForwardIPRule{{
			CIDR: "10.0.0.0/8",
			UDP:  config.PortList{{Start: 53, End: 53}},
		}},
	}
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger: logging.New("test"), configuration: newConfigurationManager(current),
		clientRegistry: session.NewRegistry(), authenticationStore: authentication.NewStore(snapshot),
		managed: newManagedCoordinator(),
	}
	candidate := current
	candidate.Forwards.Rules = nil
	if err := service.applyConfigurationCandidate(t.Context(), candidate); err == nil {
		t.Fatal("enabled Forward policy without rules was accepted")
	}
	updated := service.configuration.snapshot()
	if updated.Generation != 8 || !reflect.DeepEqual(updated.Forwards, current.Forwards) {
		t.Fatal("rejected Forward policy changed the active snapshot")
	}
}

func TestApplyConfigurationCandidateChangesLogLevelRepeatedly(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
		managed:             newManagedCoordinator(),
	}
	activeLogger := toolkitlogger.Logrus()
	originalLevel := activeLogger.GetLevel()
	t.Cleanup(func() {
		activeLogger.SetLevel(originalLevel)
	})

	for _, testCase := range []struct {
		configured config.LogLevel
		expected   logrus.Level
	}{
		{configured: config.LogLevelDebug, expected: logrus.DebugLevel},
		{configured: config.LogLevelTrace, expected: logrus.TraceLevel},
		{configured: config.LogLevelError, expected: logrus.ErrorLevel},
	} {
		candidate := service.configuration.snapshot()
		candidate.LogLevel = testCase.configured
		if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
			t.Fatalf("apply log level %q: %v", testCase.configured, err)
		}
		if service.configuration.snapshot().LogLevel != testCase.configured {
			t.Fatalf(
				"configuration log level was not updated to %q",
				testCase.configured,
			)
		}
		if activeLogger.GetLevel() != testCase.expected {
			t.Fatalf(
				"logger level = %s, want %s",
				activeLogger.GetLevel(),
				testCase.expected,
			)
		}
	}
}

func TestRejectedConfigurationCandidateKeepsLogLevel(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
	}
	activeLogger := toolkitlogger.Logrus()
	originalLevel := activeLogger.GetLevel()
	t.Cleanup(func() {
		activeLogger.SetLevel(originalLevel)
	})
	activeLogger.SetLevel(logrus.InfoLevel)

	candidate := current
	candidate.LogLevel = config.LogLevelTrace
	candidate.Transport.ListenAddress = "127.0.0.1:7001"
	if err := service.applyConfigurationCandidate(t.Context(), candidate); err == nil {
		t.Fatal("restart-required candidate was accepted")
	}
	if activeLogger.GetLevel() != logrus.InfoLevel {
		t.Fatalf("rejected candidate changed logger level to %s", activeLogger.GetLevel())
	}
	if service.configuration.snapshot().LogLevel != current.LogLevel {
		t.Fatal("rejected candidate changed configuration log level")
	}
}

func TestApplyConfigurationCandidateReportsRestartField(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	candidate := current
	candidate.Transport.ListenAddress = "127.0.0.1:7001"
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
	}
	err = service.applyConfigurationCandidate(t.Context(), candidate)
	var restartError restartRequiredError
	if !errors.As(err, &restartError) ||
		restartError.field != "transport.listen_address" {
		t.Fatalf("expected precise restart field, got %v", err)
	}
}

func TestApplyConfigurationCandidateReloadsHTTPSCertificatePaths(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	certificateFile, keyFile := writeQUICServerCertificate(t)
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	current.Proxies.HTTP.Listeners.HTTPS = config.HTTPSConfig{
		ListenAddress: "127.0.0.1:8443",
		Certificates: []config.HTTPSCertificateConfig{{
			Domains:  []string{"localhost"},
			CertFile: certificateFile,
			KeyFile:  keyFile,
		}}}
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	certificateManager, err := newHTTPSCertificateManager(
		logging.New("test"),
		current.Proxies.HTTP.Listeners.HTTPS,
	)
	if err != nil {
		t.Fatal(err)
	}
	initialSnapshot := certificateManager.snapshot.Load()
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
		httpsCertificates:   certificateManager,
		managed:             newManagedCoordinator(),
	}

	replacementCertificateFile, replacementKeyFile := writeQUICServerCertificate(t)
	candidate := current
	candidate.Proxies.HTTP.Listeners.HTTPS = config.HTTPSConfig{
		ListenAddress: current.Proxies.HTTP.Listeners.HTTPS.ListenAddress,
		Certificates: []config.HTTPSCertificateConfig{{
			Domains:  []string{"localhost"},
			CertFile: replacementCertificateFile,
			KeyFile:  replacementKeyFile,
		}}}
	if err := service.applyConfigurationCandidate(t.Context(), candidate); err != nil {
		t.Fatalf("apply HTTPS certificate path update: %v", err)
	}
	if !reflect.DeepEqual(service.configuration.snapshot().Proxies.HTTP.Listeners.HTTPS, candidate.Proxies.HTTP.Listeners.HTTPS) {
		t.Fatal("HTTPS certificate paths were not published")
	}
	if certificateManager.snapshot.Load() == initialSnapshot {
		t.Fatal("HTTPS certificate path update did not replace the certificate")
	}
	activeSnapshot := certificateManager.snapshot.Load()
	invalidCandidate := candidate
	invalidCandidate.Proxies.HTTP.Listeners.HTTPS.Certificates = append(
		[]config.HTTPSCertificateConfig(nil),
		candidate.Proxies.HTTP.Listeners.HTTPS.Certificates...,
	)
	invalidCandidate.Proxies.HTTP.Listeners.HTTPS.Certificates[0].KeyFile = replacementCertificateFile
	if err := service.applyConfigurationCandidate(t.Context(), invalidCandidate); err == nil {
		t.Fatal("invalid HTTPS certificate path update was accepted")
	}
	if !reflect.DeepEqual(service.configuration.snapshot().Proxies.HTTP.Listeners.HTTPS, candidate.Proxies.HTTP.Listeners.HTTPS) {
		t.Fatal("invalid HTTPS certificate update changed the configuration")
	}
	if certificateManager.snapshot.Load() != activeSnapshot {
		t.Fatal("invalid HTTPS certificate update replaced the active certificate")
	}
}

func TestReloadCannotGenerateNewSharedToken(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	empty := ""
	for _, test := range []struct {
		name      string
		current   config.ServerAuthenticationConfig
		candidate config.ServerAuthenticationConfig
	}{
		{
			name:      "explicit to empty",
			current:   config.ServerAuthenticationConfig{Shared: config.SharedAuthenticationConfig{Enabled: true, Token: token}},
			candidate: config.ServerAuthenticationConfig{Shared: config.SharedAuthenticationConfig{Enabled: true, Token: empty}},
		},
		{
			name:      "disabled to empty",
			current:   config.ServerAuthenticationConfig{ManagedClientsDir: "managed"},
			candidate: config.ServerAuthenticationConfig{ManagedClientsDir: "managed", Shared: config.SharedAuthenticationConfig{Enabled: true, Token: empty}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			current, candidate := config.DefaultServer(), config.DefaultServer()
			current.Authentication = test.current
			candidate.Authentication = test.candidate
			_, err := new(Service).prepareConfigurationCandidate(current, candidate)
			var restartError restartRequiredError
			if !errors.As(err, &restartError) || restartError.field != "authentication.shared.token" {
				t.Fatalf("expected shared Token restart requirement, got %v", err)
			}
		})
	}
}

func TestConfigurationReloadWaitsForAuthenticationRegistrationBarrier(t *testing.T) {
	token := "shared-token-with-at-least-32-random-bytes"
	current := config.DefaultServer()
	current.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	candidate := current
	candidate.LogLevel = config.LogLevelDebug
	snapshot, err := config.BuildAuthenticationSnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{
		logger:              logging.New("test"),
		configuration:       newConfigurationManager(current),
		clientRegistry:      session.NewRegistry(),
		authenticationStore: authentication.NewStore(snapshot),
		managed:             newManagedCoordinator(),
	}

	service.authenticationBarrier.RLock()
	results := make(chan error, 1)
	go func() {
		results <- service.applyConfigurationCandidate(t.Context(), candidate)
	}()
	select {
	case err := <-results:
		service.authenticationBarrier.RUnlock()
		t.Fatalf("reload crossed the authentication registration barrier: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	service.authenticationBarrier.RUnlock()
	select {
	case err := <-results:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("reload did not continue after registration barrier release")
	}
}
func TestForwardReloadOnlyInvalidatesMatchedRule(t *testing.T) {
	build := func(tcpEnd, udpEnd, otherEnd uint16) *forwardPolicyIndex {
		configuration := config.DefaultServer()
		configuration.Forwards.Enabled = true
		configuration.Forwards.Rules = []config.ForwardIPRule{{
			CIDR: "10.0.0.0/8",
			TCP:  config.PortList{{Start: 80, End: tcpEnd}, {Start: 443, End: otherEnd}},
			UDP:  config.PortList{{Start: 53, End: udpEnd}},
		}}
		return indexForwardPolicy(configuration)
	}
	identity := authentication.Context{Mode: authentication.ModeShared}
	declaration := protocol.ForwardDeclaration{Type: protocol.ForwardTypeTCP, TargetIP: "10.0.0.1", TargetPort: 80}
	current := build(80, 53, 443)
	if forwardPolicyChanged(current, build(80, 54, 444), identity, declaration) {
		t.Fatal("other port or protocol invalidated an unrelated TCP binding")
	}
	if !forwardPolicyChanged(current, build(81, 53, 443), identity, declaration) {
		t.Fatal("missed a change to the matched TCP interval")
	}
	declaration.Type, declaration.TargetPort = protocol.ForwardTypeUDP, 53
	if !forwardPolicyChanged(current, build(80, 54, 443), identity, declaration) {
		t.Fatal("missed a change to the matched UDP interval")
	}
}

func TestRestartDiagnosticsUseNestedYAMLPaths(t *testing.T) {
	for _, test := range []struct {
		field  string
		change func(*config.ServerConfig)
	}{
		{"proxies.http.listeners.http.listen_address", func(c *config.ServerConfig) { c.Proxies.HTTP.Listeners.HTTP.ListenAddress = ":8080" }},
		{"proxies.http.listeners.https.listen_address", func(c *config.ServerConfig) { c.Proxies.HTTP.Listeners.HTTPS.ListenAddress = ":8443" }},
		{"proxies.http.timeouts.backend_idle_timeout", func(c *config.ServerConfig) { c.Proxies.HTTP.Timeouts.BackendIdleTimeout = time.Minute }},
		{"proxies.http.limits.max_backend_connections", func(c *config.ServerConfig) { c.Proxies.HTTP.Limits.MaxBackendConnections-- }},
		{"proxies.udp.associations.max_per_proxy", func(c *config.ServerConfig) { c.Proxies.UDP.MaxAssociationsPerProxy-- }},
		{"proxies.udp.queue.max_bytes", func(c *config.ServerConfig) { c.Proxies.UDP.MaxQueuedBytes-- }},
	} {
		t.Run(test.field, func(t *testing.T) {
			current := config.DefaultServer()
			candidate := current
			test.change(&candidate)
			_, err := new(Service).prepareConfigurationCandidate(current, candidate)
			var restart restartRequiredError
			if !errors.As(err, &restart) || restart.field != test.field {
				t.Fatalf("restart field for %s: %v", test.field, err)
			}
		})
	}
}

func TestRemovingLastDirectoryDoesNotEnableShared(t *testing.T) {
	current := config.DefaultServer()
	current.Authentication.ManagedClientsDir = "managed"
	candidate := config.DefaultServer()
	prepared, err := new(Service).prepareConfigurationCandidate(current, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.configuration.Authentication.Shared.Enabled || prepared.configuration.Authentication.NeedsGeneratedSharedToken() {
		t.Fatal("removing directory enabled Shared")
	}
}
