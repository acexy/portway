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

func TestVNetStatusRejectsInvalidDiagnosticsBeforeActivation(t *testing.T) {
	service := &Service{vnetRuntime: &serverVNetRuntime{}}
	session := &controlSession{logger: logging.New("test"), capabilities: []protocol.Capability{protocol.CapabilityVNetIPv4}}
	for _, payload := range []string{
		`{"state":"unknown","pool_generation":1,"config_generation":1}`,
		`{"state":"active","config_generation":1}`,
		`{"state":"active","pool_generation":1,"config_generation":1,"code":"invalid\ncode"}`,
		`{"state":"active","pool_generation":1,"config_generation":1,"code":"` + strings.Repeat("a", 65) + `"}`,
	} {
		if err := service.handleVNetMessage(session, protocol.Envelope{Type: protocol.MessageVNetStatus, Payload: []byte(payload)}); err == nil {
			t.Error("accepted invalid VNet status")
		}
	}
}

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

type controlResult struct {
	closed bool
	err    error
}

func serveTestControl(t *testing.T, service *Service, needsConfiguration bool, capabilities ...protocol.Capability) (net.Conn, <-chan controlResult) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := service.clientRegistry.Register("client", "", "current", server, time.Now()); err != nil {
		t.Fatal(err)
	}
	current := &controlSession{
		clientID: "client", sessionID: "current", logger: logging.New("test"), writer: control.NewWriter(server),
		capabilities:   append([]protocol.Capability{protocol.CapabilityJSONControl}, capabilities...),
		authentication: authentication.Context{Mode: authentication.ModeShared, ClientID: "client"},
	}
	done := make(chan controlResult, 1)
	go func() {
		defer server.Close()
		closed, err := service.serveControlMessages(server, current, needsConfiguration, nil)
		done <- controlResult{closed, err}
	}()
	return client, done
}

func TestServeControlMessagesAcceptsGracefulClose(t *testing.T) {
	service := &Service{clientRegistry: session.NewRegistry()}
	client, done := serveTestControl(t, service, false, protocol.CapabilityTCP)
	request := protocol.CloseSession{SessionID: "current", Reason: protocol.CloseReasonClientShutdown}
	if err := protocol.WriteControl(client, protocol.MessageCloseSession, request); err != nil {
		t.Fatal(err)
	}
	envelope, err := protocol.ReadControl(client)
	if err != nil || envelope.Type != protocol.MessageCloseAck {
		t.Fatalf("close acknowledgment: type=%s err=%v", envelope.Type, err)
	}
	var ack protocol.CloseAck
	if err := protocol.DecodePayload(envelope, &ack); err != nil || ack.SessionID != "current" {
		t.Fatalf("close acknowledgment: session=%q err=%v", ack.SessionID, err)
	}
	if _, created, _, err := service.clientRegistry.Register("client", "", "next", nil, time.Now()); err != nil || !created {
		t.Fatalf("client ID still reserved after close acknowledgment: %v", err)
	}
	if result := <-done; result.err != nil || !result.closed {
		t.Fatalf("graceful close failed: %+v", result)
	}
}

func TestServeControlMessagesRequiresInitialConfigurationSynchronization(t *testing.T) {
	client, done := serveTestControl(t, &Service{clientRegistry: session.NewRegistry()}, true, protocol.CapabilityTCP)
	if err := protocol.WriteControl(client, protocol.MessagePing, protocol.Heartbeat{Sequence: 1}); err != nil {
		t.Fatal(err)
	}
	if err := (<-done).err; err == nil || !strings.Contains(err.Error(), "expected initial sync_configuration") {
		t.Fatalf("unexpected initial message error: %v", err)
	}
}

func TestServeControlMessagesRejectsTCPMessageWithoutCapability(t *testing.T) {
	client, done := serveTestControl(t, &Service{clientRegistry: session.NewRegistry()}, true)
	request := protocol.SyncConfiguration{
		Revision: 1,
		Proxies:  []protocol.ProxyDeclaration{{Name: "web", Type: protocol.ProxyTypeTCP, RemotePort: 8080}},
		Forwards: []protocol.ForwardDeclaration{},
	}
	if err := protocol.WriteControlWithRequestID(client, protocol.MessageSyncConfiguration, "request-one", request); err != nil {
		t.Fatal(err)
	}
	envelope, err := protocol.ReadControl(client)
	if err != nil || envelope.Type != protocol.MessageSyncConfigurationResult || envelope.RequestID != "request-one" {
		t.Fatalf("configuration response: type=%s request=%q err=%v", envelope.Type, envelope.RequestID, err)
	}
	var rejection protocol.SyncConfigurationResult
	if err := protocol.DecodePayload(envelope, &rejection); err != nil {
		t.Fatal(err)
	}
	if rejection.Status != protocol.ConfigurationSyncStatusRejected || rejection.Error == nil ||
		rejection.Error.Code != protocol.ConfigurationErrorProxyTypeNotAllowed {
		t.Fatalf("unexpected capability rejection: %+v", rejection)
	}
	if err := (<-done).err; !errors.Is(err, errConfigurationRejected) {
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
