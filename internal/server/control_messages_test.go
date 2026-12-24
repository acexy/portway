package server

import (
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/limits"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/session"
)

func TestForwardNotificationsRequireForwardCapability(t *testing.T) {
	service := &Service{}
	session := &controlSession{capabilities: []protocol.Capability{protocol.CapabilityTCP}}
	for _, kind := range []protocol.MessageType{protocol.MessageCancelForwardLink, protocol.MessageForwardLinkFailed} {
		envelope := protocol.Envelope{Type: kind, Payload: []byte(`{"link_id":"link"}`)}
		if err := service.handleLinkMessage(session, envelope); err == nil || !strings.Contains(err.Error(), "capability") {
			t.Fatalf("%s: expected capability rejection, got %v", kind, err)
		}
	}
}

func TestCloseSessionRejectsInvalidReasonBeforeRemoval(t *testing.T) {
	for _, payload := range []string{`{"session_id":"current"}`, `{"session_id":"current","reason":"unknown"}`} {
		service := &Service{clientRegistry: session.NewRegistry()}
		if _, _, _, err := service.clientRegistry.Register("client", "", "current", nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		if !service.clientRegistry.Activate("client", "current", time.Now()) {
			t.Fatal("failed to activate test session")
		}
		current := &controlSession{clientID: "client", sessionID: "current", logger: logging.New("test"), writer: control.NewWriter(io.Discard)}
		closed, err := service.handleCloseSession(current, protocol.Envelope{Type: protocol.MessageCloseSession, Payload: []byte(payload)})
		if closed || err == nil || !service.clientRegistry.Active("client", "current") {
			t.Errorf("invalid reason removed session: %s", payload)
		}
	}
}

func TestServeControlMessagesAcceptsGracefulClose(t *testing.T) {
	t.Parallel()

	clientConnection, serverConnection := net.Pipe()
	defer clientConnection.Close()
	defer serverConnection.Close()

	type serverResult struct {
		gracefullyClosed bool
		err              error
	}
	results := make(chan serverResult, 1)
	service := &Service{clientRegistry: session.NewRegistry()}
	if _, _, _, err := service.clientRegistry.Register("client-one", "", "session-one", serverConnection, time.Now()); err != nil {
		t.Fatal(err)
	}
	writer := control.NewWriter(serverConnection)
	go func() {
		gracefullyClosed, err := service.serveControlMessages(serverConnection, &controlSession{
			clientID: "client-one", sessionID: "session-one", logger: logging.New("test").WithFields(map[string]any{
				"client_id":  "client-one",
				"session_id": "session-one",
			}),
			writer: writer, capabilities: []protocol.Capability{protocol.CapabilityTCP, protocol.CapabilityJSONControl}, authentication: authentication.Context{Mode: authentication.ModeShared, ClientID: "client-one"},
		}, false, nil)
		results <- serverResult{gracefullyClosed: gracefullyClosed, err: err}
	}()

	if err := protocol.WriteControl(
		clientConnection,
		protocol.MessageCloseSession,
		protocol.CloseSession{
			SessionID: "session-one",
			Reason:    protocol.CloseReasonClientShutdown,
		},
	); err != nil {
		t.Fatalf("write close session: %v", err)
	}

	envelope, err := protocol.ReadControl(clientConnection)
	if err != nil {
		t.Fatalf("read close acknowledgment: %v", err)
	}
	if envelope.Type != protocol.MessageCloseAck {
		t.Fatalf("unexpected response type: %s", envelope.Type)
	}
	var acknowledgment protocol.CloseAck
	if err := protocol.DecodePayload(envelope, &acknowledgment); err != nil {
		t.Fatalf("decode close acknowledgment: %v", err)
	}
	if acknowledgment.SessionID != "session-one" {
		t.Fatalf("unexpected acknowledged session ID %q", acknowledgment.SessionID)
	}

	// The acknowledgment must already permit a fresh registration.
	if _, created, _, err := service.clientRegistry.Register("client-one", "", "session-two", serverConnection, time.Now()); err != nil || !created {
		t.Fatalf("client ID still reserved after close acknowledgment: %v", err)
	}

	result := <-results
	if result.err != nil || !result.gracefullyClosed {
		t.Fatalf(
			"graceful close failed: closed=%t error=%v",
			result.gracefullyClosed,
			result.err,
		)
	}
}

func TestServeControlMessagesRequiresInitialConfigurationSynchronization(t *testing.T) {
	t.Parallel()

	clientConnection, serverConnection := net.Pipe()
	defer clientConnection.Close()
	defer serverConnection.Close()

	results := make(chan error, 1)
	service := &Service{}
	go func() {
		_, err := service.serveControlMessages(serverConnection, &controlSession{
			clientID: "client-one", sessionID: "session-one", logger: logging.New("test"),
			writer: control.NewWriter(serverConnection), capabilities: []protocol.Capability{protocol.CapabilityTCP, protocol.CapabilityJSONControl}, authentication: authentication.Context{Mode: authentication.ModeShared, ClientID: "client-one"},
		}, true, nil)
		results <- err
	}()

	if err := protocol.WriteControl(
		clientConnection,
		protocol.MessagePing,
		protocol.Heartbeat{Sequence: 1},
	); err != nil {
		t.Fatal(err)
	}
	if err := <-results; err == nil ||
		!strings.Contains(err.Error(), "expected initial sync_configuration") {
		t.Fatalf("unexpected initial message error: %v", err)
	}
}

func TestServeControlMessagesRejectsTCPMessageWithoutCapability(t *testing.T) {
	t.Parallel()

	clientConnection, serverConnection := net.Pipe()
	defer clientConnection.Close()
	defer serverConnection.Close()

	results := make(chan error, 1)
	service := &Service{}
	go func() {
		_, err := service.serveControlMessages(serverConnection, &controlSession{
			clientID: "client-one", sessionID: "session-one", logger: logging.New("test"),
			writer: control.NewWriter(serverConnection), capabilities: []protocol.Capability{protocol.CapabilityJSONControl}, authentication: authentication.Context{Mode: authentication.ModeShared, ClientID: "client-one"},
		}, true, nil)
		results <- err
	}()

	if err := protocol.WriteControlWithRequestID(
		clientConnection,
		protocol.MessageSyncConfiguration,
		"request-one",
		protocol.SyncConfiguration{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				{Name: "web", Type: protocol.ProxyTypeTCP, RemotePort: 8080},
			},
			Forwards: []protocol.ForwardDeclaration{},
		},
	); err != nil {
		t.Fatalf("write proxy synchronization: %v", err)
	}
	envelope, err := protocol.ReadControl(clientConnection)
	if err != nil {
		t.Fatal(err)
	}
	var rejection protocol.SyncConfigurationResult
	if err := protocol.DecodePayload(envelope, &rejection); err != nil {
		t.Fatal(err)
	}
	if rejection.Status != protocol.ConfigurationSyncStatusRejected || rejection.Error == nil ||
		rejection.Error.Code != protocol.ConfigurationErrorProxyTypeNotAllowed {
		t.Fatalf("unexpected capability rejection: %+v", rejection)
	}

	err = <-results
	if !errors.Is(err, errConfigurationRejected) {
		t.Fatalf("unexpected capability validation error: %v", err)
	}
}

func TestControlConfigurationReplayKeepsLiveTCPLink(t *testing.T) {
	logger := logging.New("test")
	service := NewService(logger, config.DefaultServer())
	service.linkBroker = link.NewBroker(t.Context())
	defer service.linkBroker.Close()
	allow := func(authentication.Context, protocol.ForwardDeclaration) (bool, bool) { return true, true }
	service.forwardRegistry = forwardregistry.New(service.linkBroker, allow, config.DefaultUDPConfig, service.clientRegistry.Active)
	defer service.forwardRegistry.Close()
	service.proxyRegistry = proxyregistry.New(t.Context(), logger, "127.0.0.1", service.linkBroker, false, config.HTTPConfig{})
	defer service.proxyRegistry.Close()

	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	deadline := time.Now().Add(5 * time.Second)
	client.SetDeadline(deadline)
	_, _, _, registrationError := service.clientRegistry.Register("client", "", "session", server, time.Now())
	if registrationError != nil {
		t.Fatal(registrationError)
	}
	writer := control.NewWriter(server)
	auth := authentication.Context{Mode: authentication.ModeShared}
	service.proxyRegistry.AttachAuthenticated("client", "session", writer, auth, 0)
	var activations atomic.Int32
	done := make(chan error, 1)
	go func() {
		_, err := service.serveControlMessages(server, &controlSession{
			clientID: "client", sessionID: "session", logger: logger, writer: writer,
			capabilities: []protocol.Capability{protocol.CapabilityTCP, protocol.CapabilityTCPForward}, authentication: auth,
		}, true, func() { activations.Add(1) })
		done <- err
	}()
	defer func() {
		client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("control loop did not exit")
		}
	}()

	address := reserveTCPAddress(t)
	request := protocol.SyncConfiguration{Revision: 1, Proxies: []protocol.ProxyDeclaration{{
		Name: "echo", Type: protocol.ProxyTypeTCP, RemotePort: uint16(address.Port),
	}}, Forwards: []protocol.ForwardDeclaration{{
		Name: "db", Type: protocol.ForwardTypeTCP, TargetIP: "127.0.0.1", TargetPort: 5432,
	}}}
	var applied protocol.SyncConfigurationResult
	exchange := func(id string, request protocol.SyncConfiguration, status protocol.ConfigurationSyncStatus) {
		t.Helper()
		if err := protocol.WriteControlWithRequestID(client, protocol.MessageSyncConfiguration, id, request); err != nil {
			t.Fatal(err)
		}
		frame, err := protocol.ReadControl(client)
		if err != nil || frame.Type != protocol.MessageSyncConfigurationResult || frame.RequestID != id {
			t.Fatalf("unexpected sync response: %s %s %v", frame.Type, frame.RequestID, err)
		}
		var result protocol.SyncConfigurationResult
		if err := protocol.DecodePayload(frame, &result); err != nil || result.Status != status {
			t.Fatalf("result = %+v, err = %v", result, err)
		}
		if status == protocol.ConfigurationSyncStatusApplied {
			if len(result.Proxies) != 1 || len(result.Forwards) != 1 || result.Forwards[0].BindingID == "" {
				t.Fatal("missing applied binding")
			}
			if applied.Revision != 0 && !reflect.DeepEqual(result, applied) {
				t.Fatal("replay changed the applied configuration result")
			}
			applied = result
		}
		if status == protocol.ConfigurationSyncStatusRejected && (result.Error == nil || result.Error.Code != "invalid_request" || result.Error.Retryable) {
			t.Fatalf("unexpected rejection: %+v", result.Error)
		}
	}
	ping := func(sequence uint64) {
		t.Helper()
		if err := protocol.WriteControl(client, protocol.MessagePing, protocol.Heartbeat{Sequence: sequence}); err != nil {
			t.Fatal(err)
		}
		frame, err := protocol.ReadControl(client)
		if err != nil || frame.Type != protocol.MessagePong {
			t.Fatalf("missing Pong: %v %v", frame.Type, err)
		}
	}

	exchange("first", request, protocol.ConfigurationSyncStatusApplied)
	ping(1)
	visitor, err := net.DialTimeout("tcp", address.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	visitor.SetDeadline(deadline)
	frame, err := protocol.ReadControl(client)
	if err != nil || frame.Type != protocol.MessageOpenLink {
		t.Fatalf("missing TCP offer: %v %v", frame.Type, err)
	}
	var offer protocol.OpenLink
	if err := protocol.DecodePayload(frame, &offer); err != nil {
		t.Fatal(err)
	}
	data, backend := net.Pipe()
	defer backend.Close()
	backend.SetDeadline(deadline)
	go func() {
		defer data.Close()
		_ = service.linkBroker.Bind(t.Context(), data, protocol.BindLink{
			Direction: protocol.LinkDirectionProxy,
			ClientID:  "client", SessionID: "session", LinkID: offer.LinkID,
			Ticket: offer.Ticket, BindingID: offer.BindingID, ProxyType: protocol.ProxyTypeTCP,
		}, auth)
	}()
	if frame, err := protocol.ReadControl(backend); err != nil || frame.Type != protocol.MessageBindResult {
		t.Fatalf("missing bind response: %s %v", frame.Type, err)
	}
	exchange("first", request, protocol.ConfigurationSyncStatusApplied)
	exchange("other", request, protocol.ConfigurationSyncStatusApplied)
	changed := request
	changed.Revision++
	exchange("higher", changed, protocol.ConfigurationSyncStatusRejected)
	changed = request
	changed.Forwards = []protocol.ForwardDeclaration{}
	exchange("without_forward", changed, protocol.ConfigurationSyncStatusRejected)
	changed.Proxies = []protocol.ProxyDeclaration{}
	exchange("empty", changed, protocol.ConfigurationSyncStatusRejected)
	changed = request
	changed.Proxies = make([]protocol.ProxyDeclaration, limits.HardMaxBindingsPerClient+1)
	exchange("excess", changed, protocol.ConfigurationSyncStatusRejected)
	changed.Proxies = []protocol.ProxyDeclaration{{Name: "other", Type: protocol.ProxyTypeTCP, RemotePort: uint16(address.Port)}}
	exchange("first", changed, protocol.ConfigurationSyncStatusRejected)
	ping(2)
	if activations.Load() != 1 {
		t.Fatalf("activation count = %d", activations.Load())
	}
	forward := service.forwardRegistry.Offer("client", "session", protocol.RequestForwardLink{
		RequestID: "new", Name: "db", Type: protocol.ForwardTypeTCP, BindingID: applied.Forwards[0].BindingID,
	})
	if forward.Error != nil {
		t.Fatalf("original Forward binding lost: %+v", forward.Error)
	}
	if err := protocol.WriteControl(client, protocol.MessageCancelForwardLink, protocol.CancelForwardLink{LinkID: forward.LinkID}); err != nil {
		t.Fatal(err)
	}
	ping(3) // A one-way cancellation must not echo a second cancel frame.
	if service.linkBroker.SnapshotStats().Pending != 0 {
		t.Fatal("Forward cancellation retained the offer")
	}
	if _, err := visitor.Write([]byte("live")); err != nil {
		t.Fatal(err)
	}
	var payload [4]byte
	if _, err := io.ReadFull(backend, payload[:]); err != nil || string(payload[:]) != "live" {
		t.Fatalf("original link lost: %q %v", payload, err)
	}
}
