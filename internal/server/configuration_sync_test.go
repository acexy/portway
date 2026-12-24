package server

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/acexy/golang-toolkit/util/json"
	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/limits"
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
			if !errors.Is(err, errConfigurationRejected) {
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
	if !errors.Is(err, errConfigurationRejected) {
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

func TestConfigurationDeclarationLimits(t *testing.T) {
	entries := strings.Repeat("{},", limits.HardMaxBindingsPerClient-1) + "{}"
	for _, test := range []struct {
		name, format, entries, extra string
		code                         protocol.ConfigurationErrorCode
	}{
		{"proxies", `{"proxies":[%s],"forwards":[],"revision":7}`, entries, ",{}", "capacity_exceeded"},
		{"forwards", `{"forwards":[%s],"proxies":[],"revision":7}`, entries, ",{}", "forward_limit_exceeded"},
		{"schemes", `{"proxies":[{"public_schemes":[%s]}],"forwards":[],"revision":7}`, `"http","https"`, `,"http"`, "invalid_proxy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The revision can follow the oversized array.
			declaration := func(items string) protocol.Envelope {
				return protocol.Envelope{RequestID: "request", Payload: []byte(fmt.Sprintf(test.format, items))}
			}
			var request protocol.SyncConfiguration
			if err := protocol.DecodePayload(declaration(test.entries), &request); err != nil ||
				request.Revision != 7 || (test.name != "schemes" && len(request.Proxies)+len(request.Forwards) != limits.HardMaxBindingsPerClient) {
				t.Fatalf("declarations at limit: %v", err)
			}
			for _, excess := range []string{test.extra, strings.Repeat(",null", 2048)} {
				var output bytes.Buffer
				session := &controlSession{writer: control.NewWriter(&output)}
				_, err := (&Service{}).synchronizeConfiguration(session, declaration(test.entries+excess))
				if !errors.Is(err, errConfigurationRejected) {
					t.Fatalf("excess declarations: %v", err)
				}
				response, err := protocol.ReadControl(&output)
				if err != nil {
					t.Fatal(err)
				}
				var result protocol.SyncConfigurationResult
				if err := protocol.DecodePayload(response, &result); err != nil || result.Revision != 7 ||
					result.Error == nil || result.Error.Code != test.code || result.Error.Retryable {
					t.Fatalf("rejection = %+v, error = %v", result.Error, err)
				}
			}
		})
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
	rejection.ResourceName = "invalid\nname"
	_, err := service.rejectConfigurationSync(&controlSession{
		writer: control.NewWriter(&output),
	}, "request_one", 7, rejection)
	if !errors.Is(err, errConfigurationRejected) {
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
	expected := protocol.SyncConfigurationResult{
		Revision: 7, Status: protocol.ConfigurationSyncStatusRejected, Error: invalidConfigurationRequest("rejected"),
		Proxies: []protocol.ProxyResult{}, Forwards: []protocol.ForwardResult{},
	}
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
			if !errors.Is(err, errConfigurationRejected) {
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
