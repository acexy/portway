package server

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/session"
	"github.com/acexy/portway/internal/transport"
)

func TestClientConnectionLogFieldsIncludeBoundDataIdentity(t *testing.T) {
	cause := errors.New("stream canceled")
	err := withClientConnectionContext(cause, map[string]any{
		"client_id":  "managed-a",
		"session_id": "session-a",
		"link_id":    "link-a",
	})
	fields := clientConnectionLogFields(transport.Inbound{
		Role: protocol.RoleData, RemoteAddress: "127.0.0.1:9000",
	}, err)
	if !errors.Is(err, cause) {
		t.Fatal("connection context did not preserve the original error")
	}
	for name, expected := range map[string]any{
		"connection_role": "data",
		"remote_address":  "127.0.0.1:9000",
		"client_id":       "managed-a",
		"session_id":      "session-a",
		"link_id":         "link-a",
	} {
		if fields[name] != expected {
			t.Fatalf("field %s = %v, want %v", name, fields[name], expected)
		}
	}
}

func TestDataBindingRequiresCurrentControlOwner(t *testing.T) {
	service := &Service{clientRegistry: session.NewRegistry()}
	identity := setupManagedGeneration(t, service, 1)
	controlConn, peer := net.Pipe()
	defer controlConn.Close()
	defer peer.Close()
	owner := &testStream{Conn: controlConn}
	now := time.Now()
	if _, _, _, err := service.clientRegistry.RegisterAuthenticated(identity.ClientID, "", "current", owner, now, identity); err != nil {
		t.Fatal(err)
	}
	check := func(parent transport.Stream, accepted bool) {
		t.Helper()
		data := transport.Inbound{Authentication: identity, ParentControl: parent}
		release, err := service.dataBindingGuard(data, identity.ClientID, "current").Enter()
		if err == nil {
			release()
		}
		if (err == nil) != accepted {
			t.Fatalf("binding permitted = %v, want %v", err == nil, accepted)
		}
	}
	check(owner, false)
	service.clientRegistry.Activate(identity.ClientID, "current", now)
	check(owner, true)
	check(&testStream{Conn: peer}, false)
	check(nil, true) // Independently authenticated TCP stream.
	service.clientRegistry.Disconnect(identity.ClientID, "current", now)
	check(owner, false)
	check(nil, false)
}

func TestSuspendClientPreservesProxyActivationAfterHeartbeatRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverConnection, clientConnection := net.Pipe()
	defer serverConnection.Close()
	defer clientConnection.Close()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	clientRegistry := session.NewRegistry()
	service := &Service{clientRegistry: clientRegistry}
	service.proxyRegistry = proxyregistry.New(
		ctx,
		logging.New("test"),
		"127.0.0.1",
		broker,
		false,
		config.DefaultServer().Proxies.HTTP.HTTPConfig,
	)
	defer service.proxyRegistry.Close()

	now := time.Now()
	clientRegistry.Register("client-one", "", "session-one", serverConnection, now)
	clientRegistry.Activate("client-one", "session-one", now)
	service.proxyRegistry.Attach("client-one", "session-one", control.NewWriter(serverConnection))
	service.proxyRegistry.Activate("client-one", "session-one")
	suspended, _ := clientRegistry.Sweep(
		now.Add(controlHeartbeatTimeout),
		controlHeartbeatTimeout,
	)
	if len(suspended) != 1 {
		t.Fatalf("expected one suspended session, got %v", suspended)
	}
	heartbeatAccepted, reactivated := clientRegistry.Heartbeat(
		"client-one",
		"session-one",
		1,
		now.Add(controlHeartbeatTimeout+time.Millisecond),
	)
	if !heartbeatAccepted || !reactivated {
		t.Fatal("heartbeat did not reactivate the suspended session")
	}
	if service.suspendClient(suspended[0]) {
		t.Fatal("stale suspension was reported as applied")
	}
	if !service.proxyRegistry.Active("client-one", "session-one") {
		t.Fatal("stale suspension left the recovered proxy inactive")
	}
}

func serverTestHeartbeatAccepted(
	registry *session.Registry,
	clientID string,
	sessionID string,
	sequence uint64,
	now time.Time,
) bool {
	accepted, _ := registry.Heartbeat(clientID, sessionID, sequence, now)
	return accepted
}
