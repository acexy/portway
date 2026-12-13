package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"

	"github.com/acexy/golang-toolkit/util/json"
	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
)

func TestConfigurationRejectsForwardBoundaryBeforeRegistryWork(t *testing.T) {
	for _, test := range []struct {
		name      string
		mode      authentication.Mode
		limits    config.ForwardPermissionLimits
		collision bool
		code      protocol.ForwardErrorCode
	}{
		{"shared_name_collision", authentication.ModeShared, config.ForwardPermissionLimits{}, true, protocol.ForwardErrorInvalidForward},
		{"governed_name_collision", authentication.ModeGoverned, config.ForwardPermissionLimits{}, true, protocol.ForwardErrorInvalidForward},
		{"total_limit", authentication.ModeGoverned, config.ForwardPermissionLimits{MaxTotal: 1}, false, protocol.ForwardErrorLimitExceeded},
		{"tcp_limit", authentication.ModeGoverned, config.ForwardPermissionLimits{MaxTCP: 1}, false, protocol.ForwardErrorLimitExceeded},
		{"udp_limit", authentication.ModeGoverned, config.ForwardPermissionLimits{MaxUDP: 1}, false, protocol.ForwardErrorLimitExceeded},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := protocol.SyncConfiguration{Revision: 1, Proxies: []protocol.ProxyDeclaration{}, Forwards: []protocol.ForwardDeclaration{
				{Name: "tcp-one", Type: protocol.ForwardTypeTCP, TargetIP: "127.0.0.1", TargetPort: 80},
				{Name: "tcp-two", Type: protocol.ForwardTypeTCP, TargetIP: "127.0.0.1", TargetPort: 80},
				{Name: "udp-one", Type: protocol.ForwardTypeUDP, TargetIP: "127.0.0.1", TargetPort: 53},
				{Name: "udp-two", Type: protocol.ForwardTypeUDP, TargetIP: "127.0.0.1", TargetPort: 53},
			}}
			if test.collision {
				request.Proxies = []protocol.ProxyDeclaration{{Name: "tcp-one", Type: protocol.ProxyTypeTCP, RemotePort: 8080}}
			}
			service := &Service{configuration: newConfigurationManager(config.ServerConfig{
				GovernedClients: map[string]config.GovernedClientConfig{"client": {Permissions: config.GovernedPermissions{
					Forwards: config.GovernedForwardPermissions{Limits: test.limits},
				}}},
			})}
			payload, err := json.ToBytesError(request)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			_, err = service.synchronizeConfiguration(&controlSession{
				clientID: "client", sessionID: "session", authentication: authentication.Context{Mode: test.mode}, writer: control.NewWriter(&output),
				capabilities: []protocol.Capability{protocol.CapabilityTCP, protocol.CapabilityTCPForward, protocol.CapabilityUDPForward},
			}, protocol.Envelope{RequestID: "request", Payload: payload})
			if !errors.Is(err, errProxyRegistrationRejected) {
				t.Fatalf("unexpected rejection: %v", err)
			}
			envelope, err := protocol.ReadControl(&output)
			if err != nil {
				t.Fatal(err)
			}
			var result protocol.SyncConfigurationResult
			if err := protocol.DecodePayload(envelope, &result); err != nil {
				t.Fatal(err)
			}
			if envelope.RequestID != "request" || result.Revision != 1 || result.Status != protocol.ConfigurationSyncStatusRejected || result.Error == nil || result.Error.Code != protocol.ConfigurationErrorCode(test.code) || result.Error.ResourceKind != protocol.ConfigurationResourceForward || result.Error.Retryable {
				t.Fatalf("unexpected rejection response: %+v", result)
			}
		})
	}
}

func TestSynchronizeConfigurationReplaysCompleteResultBeforeRegistryWork(t *testing.T) {
	service := &Service{}
	request := protocol.SyncConfiguration{
		Revision: 1, Proxies: []protocol.ProxyDeclaration{},
		Forwards: []protocol.ForwardDeclaration{{
			Name: "database", Type: protocol.ForwardTypeTCP,
			TargetIP: "10.0.0.1", TargetPort: 5432,
		}},
	}
	expected := protocol.SyncConfigurationResult{
		Revision: 1, Status: protocol.ConfigurationSyncStatusApplied,
		Forwards: []protocol.ForwardResult{{Name: "database"}},
	}
	applied := &appliedConfiguration{fingerprint: configurationTestFingerprint(t, request), result: expected}
	payload, err := json.ToBytesError(request)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	result, err := service.synchronizeConfiguration(&controlSession{
		applied:  applied,
		clientID: "client", sessionID: "session", authentication: authentication.Context{Mode: authentication.ModeShared},
		writer: control.NewWriter(&output),
	}, protocol.Envelope{RequestID: "request_two", Payload: payload})
	if err != nil || !reflect.DeepEqual(result, expected) {
		t.Fatalf("replayed result = %+v, error = %v", result, err)
	}
	if output.Len() != 0 {
		t.Fatal("successful synchronization wrote a response before the control session could activate")
	}
}

func TestSynchronizeConfigurationRejectsUnnegotiatedForwardBeforeRegistryWork(t *testing.T) {
	request := protocol.SyncConfiguration{
		Revision: 1, Proxies: []protocol.ProxyDeclaration{},
		Forwards: []protocol.ForwardDeclaration{{
			Name: "database", Type: protocol.ForwardTypeTCP,
			TargetIP: "10.0.0.1", TargetPort: 5432,
		}},
	}
	payload, err := json.ToBytesError(request)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	service := &Service{}
	_, err = service.synchronizeConfiguration(&controlSession{
		clientID: "client", sessionID: "session", authentication: authentication.Context{Mode: authentication.ModeShared},
		writer: control.NewWriter(&output),
	}, protocol.Envelope{RequestID: "request_one", Payload: payload})
	if !errors.Is(err, errProxyRegistrationRejected) {
		t.Fatalf("unexpected rejection: %v", err)
	}
	envelope, err := protocol.ReadControl(&output)
	if err != nil {
		t.Fatal(err)
	}
	var result protocol.SyncConfigurationResult
	if err := protocol.DecodePayload(envelope, &result); err != nil {
		t.Fatal(err)
	}
	if envelope.RequestID != "request_one" || result.Status != protocol.ConfigurationSyncStatusRejected ||
		result.Error == nil || result.Error.Code != protocol.ConfigurationErrorForwardTypeNotAllowed ||
		result.Error.ResourceKind != protocol.ConfigurationResourceForward || result.Error.ResourceName != "database" {
		t.Fatalf("unexpected correlated rejection: %+v", result)
	}
}

func configurationTestFingerprint(t *testing.T, request protocol.SyncConfiguration) [sha256.Size]byte {
	t.Helper()
	payload, err := json.ToBytesError(request)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(payload)
}

func TestConfigurationSyncRejectsIncompleteDeclaration(t *testing.T) {
	valid := protocol.ProxyDeclaration{Name: "ssh", Type: protocol.ProxyTypeTCP, RemotePort: 22022}
	for _, request := range []protocol.SyncConfiguration{
		{Revision: 1, Proxies: []protocol.ProxyDeclaration{valid}},
		{Revision: 1, Forwards: []protocol.ForwardDeclaration{{Name: "db"}}},
		{Revision: 1, Proxies: []protocol.ProxyDeclaration{}, Forwards: []protocol.ForwardDeclaration{}},
		{Proxies: []protocol.ProxyDeclaration{valid}, Forwards: []protocol.ForwardDeclaration{}},
	} {
		var session controlSession
		if _, rejection := session.checkDeclaration("request", request); rejection == nil || rejection.Code != "invalid_request" {
			t.Fatalf("invalid declaration accepted: %+v", request)
		}
	}
}

type configurationRejectionFailWriter struct{ err error }

func (writer configurationRejectionFailWriter) Write([]byte) (int, error) { return 0, writer.err }

func TestConfigurationRejectionPreservesWriteFailure(t *testing.T) {
	writeError := errors.New("response write failed")
	service := &Service{}
	_, err := service.rejectConfigurationSync(&controlSession{
		writer: control.NewWriter(configurationRejectionFailWriter{err: writeError}),
	}, "request_one", 7, invalidConfigurationRequest("rejected"))
	if !errors.Is(err, writeError) {
		t.Fatalf("write failure replaced: %v", err)
	}
}

func TestConfigurationRejectionPreservesResponse(t *testing.T) {
	var output bytes.Buffer
	service := &Service{}
	rejection := invalidConfigurationRequest("rejected")
	_, err := service.rejectConfigurationSync(&controlSession{
		writer: control.NewWriter(&output),
	}, "request_one", 7, rejection)
	if !errors.Is(err, errProxyRegistrationRejected) {
		t.Fatalf("unexpected rejection error: %v", err)
	}
	envelope, err := protocol.ReadControl(&output)
	if err != nil {
		t.Fatal(err)
	}
	var result protocol.SyncConfigurationResult
	if err := protocol.DecodePayload(envelope, &result); err != nil {
		t.Fatal(err)
	}
	expected := protocol.SyncConfigurationResult{Revision: 7, Status: protocol.ConfigurationSyncStatusRejected, Error: rejection}
	if envelope.Type != protocol.MessageSyncConfigurationResult || envelope.RequestID != "request_one" || !reflect.DeepEqual(result, expected) {
		t.Fatalf("unexpected rejection response: %+v, %+v", envelope, result)
	}
}

func TestClosedRegistryConfigurationRejectionsAreRetryable(t *testing.T) {
	for _, kind := range []protocol.ConfigurationResourceKind{protocol.ConfigurationResourceProxy, protocol.ConfigurationResourceForward} {
		t.Run(string(kind), func(t *testing.T) {
			logger := logging.New("test")
			broker := link.NewBroker(t.Context())
			defer broker.Close()
			service := &Service{
				proxyRegistry:   proxyregistry.New(t.Context(), logger, "127.0.0.1", broker, false, config.HTTPConfig{}),
				forwardRegistry: forwardregistry.New(broker, nil, config.DefaultUDPConfig, nil),
			}
			defer service.proxyRegistry.Close()
			defer service.forwardRegistry.Close()
			if kind == protocol.ConfigurationResourceProxy {
				service.proxyRegistry.Close()
			} else {
				service.forwardRegistry.Close()
			}
			request := protocol.SyncConfiguration{
				Revision: 1, Proxies: []protocol.ProxyDeclaration{{Name: "ssh", Type: protocol.ProxyTypeTCP, RemotePort: 22022}},
				Forwards: []protocol.ForwardDeclaration{},
			}
			payload, err := json.ToBytesError(request)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			session := controlSession{
				clientID: "client", sessionID: "session", authentication: authentication.Context{Mode: authentication.ModeShared},
				writer: control.NewWriter(&output), capabilities: []protocol.Capability{protocol.CapabilityTCP},
			}
			_, err = service.synchronizeConfiguration(&session, protocol.Envelope{RequestID: "request", Payload: payload})
			if !errors.Is(err, errProxyRegistrationRejected) {
				t.Fatal(err)
			}
			frame, err := protocol.ReadControl(&output)
			if err != nil {
				t.Fatal(err)
			}
			var result protocol.SyncConfigurationResult
			if err := protocol.DecodePayload(frame, &result); err != nil || result.Error == nil ||
				result.Error.Code != "session_inactive" || result.Error.ResourceKind != kind || !result.Error.Retryable {
				t.Fatalf("unexpected %s rejection: %+v, %v", kind, result.Error, err)
			}
		})
	}
}
