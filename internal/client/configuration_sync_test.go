package client

import (
	"errors"
	"testing"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func TestProxyResultsMatchCompleteDeclaration(t *testing.T) {
	declarations := []protocol.ProxyDeclaration{
		{Name: "web", Type: protocol.ProxyTypeHTTP, Domain: "web.example.com"},
		{Name: "tcp", Type: protocol.ProxyTypeTCP, RemotePort: 8080},
	}
	web := protocol.ProxyResult{Name: "web", Status: protocol.ProxyStatusActive, Domain: "web.example.com"}
	tcp := protocol.ProxyResult{Name: "tcp", Status: protocol.ProxyStatusUnchanged, RemotePort: 8080}
	if !matchesProxyResults(declarations, []protocol.ProxyResult{tcp, web}) {
		t.Fatal("valid result was rejected")
	}
	for _, results := range [][]protocol.ProxyResult{
		{web}, {web, web}, {web, tcp, tcp},
		{web, {Name: "tcp", Status: protocol.ProxyStatusActive, RemotePort: 8081}},
		{web, {Name: "tcp", RemotePort: 8080}},
		{tcp, {Name: "web", Status: protocol.ProxyStatusActive, Domain: "other.example.com"}},
	} {
		if matchesProxyResults(declarations, results) {
			t.Fatalf("inconsistent proxy results accepted: %+v", results)
		}
	}
}

func TestConfigurationResultRequiresCompleteArrays(t *testing.T) {
	request := protocol.SyncConfiguration{Revision: 1, Forwards: []protocol.ForwardDeclaration{{Name: "db"}}}
	result := protocol.SyncConfigurationResult{
		Revision: 1, Status: protocol.ConfigurationSyncStatusApplied,
		Proxies: []protocol.ProxyResult{}, Forwards: []protocol.ForwardResult{{Name: "db"}},
	}
	if err := validateConfigurationResult(request, result); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*protocol.SyncConfigurationResult){
		func(r *protocol.SyncConfigurationResult) { r.Proxies = nil },
		func(r *protocol.SyncConfigurationResult) { r.Forwards = nil },
		func(r *protocol.SyncConfigurationResult) { r.Forwards = []protocol.ForwardResult{} },
		func(r *protocol.SyncConfigurationResult) {
			r.Status = protocol.ConfigurationSyncStatusRejected
			r.Error = &protocol.ConfigurationError{Code: "invalid_request"}
		},
	} {
		invalid := result
		mutate(&invalid)
		if err := validateConfigurationResult(request, invalid); !errors.Is(err, transport.ErrProtocol) {
			t.Errorf("accepted inconsistent result: %+v", invalid)
		}
	}
}

func TestConfigurationRejectionRetryPolicy(t *testing.T) {
	for _, test := range []struct {
		name          string
		code          protocol.ConfigurationErrorCode
		retryable     bool
		protocolError bool
	}{
		{"no code", "", true, true},
		{"invalid code", "unknown\ncode", true, true},
		{"inactive", "session_inactive", true, false},
		{"port conflict", "port_conflict", false, false},
		{"incorrect permanent flag", "session_inactive", false, true},
		{"incorrect retry flag", "forward_target_not_allowed", true, true},
		{"unknown retryable", "unknown_code", true, false},
		{"unknown permanent", "unknown_code", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateConfigurationResult(protocol.SyncConfiguration{Revision: 1}, protocol.SyncConfigurationResult{
				Revision: 1, Status: protocol.ConfigurationSyncStatusRejected,
				Proxies: []protocol.ProxyResult{}, Forwards: []protocol.ForwardResult{},
				Error: &protocol.ConfigurationError{Code: test.code, Retryable: test.retryable},
			})
			if test.protocolError {
				if !errors.Is(err, transport.ErrProtocol) {
					t.Fatalf("expected protocol error, got %v", err)
				}
				return
			}
			var rejection *configurationRegistrationError
			if !errors.As(err, &rejection) || rejection.code != test.code || rejection.retryable != test.retryable {
				t.Fatalf("unexpected rejection: %v", err)
			}
		})
	}
}
